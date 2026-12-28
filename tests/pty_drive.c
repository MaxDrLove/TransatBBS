/* Runs a command on a pseudo-terminal, types a scripted sequence of keys, and
 * records everything the program prints, with @@T=ms@@ markers between steps.
 * Script lines: "<delay_ms> <keys>", keys accept \r \n \t \\ \xHH escapes.
 * Usage: pty_drive script.txt capture.raw cmd args...
 * Linux: link with -lutil. Used by tests/console.sh. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#if defined(__APPLE__)
#include <util.h>
#else
#include <pty.h>
#endif
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static double now_ms(void) {
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000.0 + t.tv_nsec / 1e6;
}

static void pump(int m, FILE *cap, double until) {
    char buf[4096];
    for (;;) {
        double left = until - now_ms();
        if (left <= 0) return;
        struct pollfd p = { m, POLLIN, 0 };
        if (poll(&p, 1, (int)left + 1) <= 0) continue;
        ssize_t n = read(m, buf, sizeof buf);
        if (n <= 0) return;
        fwrite(buf, 1, (size_t)n, cap); fflush(cap);
    }
}

static size_t unescape(const char *s, char *out) {
    size_t k = 0;
    for (; *s && *s != '\n'; s++) {
        if (*s != '\\') { out[k++] = *s; continue; }
        s++;
        if (*s == 'r') out[k++] = '\r';
        else if (*s == 'n') out[k++] = '\n';
        else if (*s == 't') out[k++] = '\t';
        else if (*s == 'x') { unsigned v; sscanf(s + 1, "%2x", &v); out[k++] = (char)v; s += 2; }
        else out[k++] = *s;
    }
    return k;
}

int main(int argc, char **argv) {
    if (argc < 4) { fprintf(stderr, "usage: pty_drive script capture cmd...\n"); return 2; }
    FILE *sc = fopen(argv[1], "r"), *cap = fopen(argv[2], "wb");
    if (!sc || !cap) { perror("open"); return 2; }
    struct winsize ws = { 40, 100, 0, 0 };
    int m;
    pid_t pid = forkpty(&m, NULL, NULL, &ws);
    if (pid < 0) { perror("forkpty"); return 2; }
    if (pid == 0) { setenv("TERM", "xterm-256color", 1); unsetenv("NO_COLOR"); execvp(argv[3], argv + 3); _exit(127); }
    double t0 = now_ms();
    char line[1024], keys[1024];
    while (fgets(line, sizeof line, sc)) {
        char *sp = strchr(line, ' ');
        int delay = atoi(line);
        pump(m, cap, now_ms() + delay);
        fprintf(cap, "\n@@T=%.0f@@\n", now_ms() - t0); fflush(cap);
        if (sp) { size_t k = unescape(sp + 1, keys); if (k && write(m, keys, k) < 0) break; }
    }
    pump(m, cap, now_ms() + 3000);
    int st = 0;
    if (waitpid(pid, &st, WNOHANG) == 0) { kill(pid, SIGINT); pump(m, cap, now_ms() + 1500); waitpid(pid, &st, 0); }
    fprintf(cap, "\n@@EXIT=%d SIG=%d@@\n", WIFEXITED(st) ? WEXITSTATUS(st) : -1, WIFSIGNALED(st) ? WTERMSIG(st) : 0);
    fclose(cap);
    return 0;
}
