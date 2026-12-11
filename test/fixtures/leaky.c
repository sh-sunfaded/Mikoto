/* leaky.c — 故意にメモリリークする e2e テスト用プロセス。
 * 1秒ごとに 1 MiB malloc して free しない。SIGTERM で止まる。 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>

static volatile sig_atomic_t running = 1;
static void on_term(int sig) { (void)sig; running = 0; }

int main(void) {
    signal(SIGTERM, on_term);
    signal(SIGINT, on_term);
    size_t chunk = 1024 * 1024; /* 1 MiB */
    long n = 0;
    while (running) {
        char *p = malloc(chunk);   /*わざと free しない (リーク行: ここが検出対象) */
        if (!p) { perror("malloc"); break; }
        memset(p, (int)(n & 0xff), chunk); /* touched -> RssAnon に乗る */
        n++;
        fprintf(stderr, "leaked %ld MiB\n", n);
        sleep(1);
    }
    return 0;
}
