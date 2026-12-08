#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

/*
 * Tests whether an arm64 macOS process can mprotect its own signed __TEXT
 * code page to RW or RWX (the core mechanism Linux wrap-buddy uses to copy
 * saved original _start instructions back over its entry-point stub in memory).
 */
int main(void) {
    long pagesz = sysconf(_SC_PAGESIZE);
    uintptr_t addr = ((uintptr_t)&main) & ~((uintptr_t)pagesz - 1);

    errno = 0;
    int rc_rwx = mprotect((void *)addr, (size_t)pagesz, PROT_READ | PROT_WRITE | PROT_EXEC);
    int err_rwx = errno;
    printf("mprotect(__TEXT, RWX): rc=%d errno=%d (%s)\n", rc_rwx, err_rwx, strerror(err_rwx));

    errno = 0;
    int rc_rw = mprotect((void *)addr, (size_t)pagesz, PROT_READ | PROT_WRITE);
    int err_rw = errno;
    printf("mprotect(__TEXT, RW):  rc=%d errno=%d (%s)\n", rc_rw, err_rw, strerror(err_rw));
    return 0;
}
