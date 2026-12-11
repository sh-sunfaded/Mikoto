/* leaky_fast.c — malloc で 1秒ごとに 2MiB リークする (拡張e2e case D の pid フィルタ検証用)。 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(void)
{
    for (;;) {
        void *p = malloc(2 * 1024 * 1024);
        if (!p) {
            perror("malloc");
            return 1;
        }
        printf("leaked 2 MiB\n");
        fflush(stdout);
        sleep(1);
    }
    return 0;
}
