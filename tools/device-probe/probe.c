#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/utsname.h>
#include <unistd.h>

#ifndef PR_GET_SECCOMP
#define PR_GET_SECCOMP 21
#endif

static void probe_address(const char *label, uintptr_t requested, size_t page_size) {
    if (requested % page_size != 0) {
        printf("%s: SKIP (0x%" PRIxPTR " is not aligned to page size %zu)\n",
               label, requested, page_size);
        return;
    }

    void *hint = (void *)requested;
    void *p = mmap(hint, page_size, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        printf("%s: mmap failed: errno=%d (%s)\n",
               label, errno, strerror(errno));
        return;
    }

    if ((uintptr_t)p == requested) {
        volatile unsigned char *bytes = (volatile unsigned char *)p;
        bytes[0] = 0x5a;
        printf("%s: AVAILABLE at requested address 0x%" PRIxPTR
               " (temporary mapping test passed)\n", label, requested);
    } else {
        printf("%s: NOT available at requested address; kernel chose 0x%" PRIxPTR
               " instead\n", label, (uintptr_t)p);
    }

    if (munmap(p, page_size) != 0) {
        printf("%s: WARNING: munmap failed: %s\n", label, strerror(errno));
    }
}

int main(void) {
    struct utsname u;
    long page_size = sysconf(_SC_PAGESIZE);

    puts("OldiOS-Android device probe");
    puts("---------------------------");

#if defined(__arm__) && !defined(__aarch64__)
    puts("process ABI: 32-bit ARM (armeabi-v7a-compatible build)");
#elif defined(__aarch64__)
    puts("process ABI: 64-bit ARM (arm64-v8a build)");
#else
    puts("process ABI: non-ARM build");
#endif

    printf("sizeof(void *): %zu bytes\n", sizeof(void *));
#if defined(__ANDROID_API__)
    printf("Android API target: %d\n", __ANDROID_API__);
#else
    puts("Android API target: not defined");
#endif

    if (uname(&u) == 0) {
        printf("kernel: %s %s (%s)\n", u.sysname, u.release, u.machine);
    } else {
        printf("uname failed: %s\n", strerror(errno));
    }

    if (page_size <= 0) {
        printf("page size query failed: %s\n", strerror(errno));
        return 1;
    }
    printf("page size: %ld bytes\n", page_size);

    errno = 0;
    int seccomp_mode = prctl(PR_GET_SECCOMP, 0, 0, 0, 0);
    if (seccomp_mode >= 0) {
        printf("current seccomp mode: %d (%s)\n", seccomp_mode,
               seccomp_mode == 0 ? "disabled" :
               seccomp_mode == 1 ? "strict" :
               seccomp_mode == 2 ? "filter" : "unknown");
    } else {
        printf("PR_GET_SECCOMP unavailable/blocked: errno=%d (%s)\n",
               errno, strerror(errno));
    }

    puts("\nAddress reservation hints (temporary mmap, never MAP_FIXED):");
    probe_address("dyld shared-cache candidate", (uintptr_t)0x30000000u,
                  (size_t)page_size);
    probe_address("commpage candidate", (uintptr_t)0xffff4000u,
                  (size_t)page_size);

    puts("\nThis probe does not install seccomp filters, change TLS,");
    puts("modify kernel settings, or keep any test mapping.");
    return 0;
}
