#include <limits.h>
#include <mach-o/dyld.h>
#include <stdio.h>
#include <stdlib.h>

extern const char *greet_message(void);

int main(int argc, char *argv[]) {
    char exe[PATH_MAX];
    uint32_t sz = sizeof(exe);
    _NSGetExecutablePath(exe, &sz);
    char real_exe[PATH_MAX];
    const char *exe_out = realpath(exe, real_exe) ? real_exe : exe;
    printf("msg: %s\n", greet_message());
    printf("argv0: %s\n", argv[0]);
    printf("ns_exe: %s\n", exe_out);
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *img = _dyld_get_image_name(i);
        if (img && img[0] == '/' && img[1] != 'u' && img[1] != 'S') {
            printf("loaded_image: %s\n", img);
        }
    }
    return 0;
}
