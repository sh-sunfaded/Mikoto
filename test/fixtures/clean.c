/* clean.c — リークしないプロセス (拡張e2e case B 用)。
 * 割り当てずに sleep ループするだけ。SIGTERM/SIGINT で綺麗に抜ける。 */
#include <signal.h>
#include <stdio.h>
#include <unistd.h>

static volatile sig_atomic_t running = 1;

static void on_signal(int sig)
{
    (void)sig;
    running = 0;
}

int main(void)
{
    signal(SIGTERM, on_signal);
    signal(SIGINT, on_signal);
    while (running) {
        sleep(1);
    }
    return 0;
}
