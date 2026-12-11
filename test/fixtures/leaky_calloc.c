/* leaky_calloc.c — calloc で 1秒ごとに 1MiB リークする (拡張e2e case C 用)。
 * リーク行は 11行目 (検収では leaky_calloc.c:10〜11 と出る)。 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(void)
{
    for (;;) {
        void *p = calloc(1, 1024 * 1024); /* リーク行 */
        if (!p) {
            perror("calloc");
            return 1;
        }
        printf("leaked 1 MiB\n");
        fflush(stdout);
        sleep(1);
    }
    return 0;
}
