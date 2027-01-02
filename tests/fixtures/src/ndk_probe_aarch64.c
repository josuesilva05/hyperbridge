// Fixture G3 "ndk": binario dinamico REAL compilado com o Android NDK
// oficial r21e (target aarch64-linux-android30, headers/CRT do NDK) rodando
// sobre o sysroot AOSP API 30 do repositorio: malloc/stdio, TLS __thread,
// pthread_create/join, dlopen/dlsym (libz), /proc/self/{maps,status,exe} e
// /system/build.prop via fopen.
// Saida esperada: "ndk ok\n"; exit(66). Falhas: 661..678.
// Compilado com o NDK r21e (fora do repo):
//   <ndk>/toolchains/llvm/prebuilt/windows-x86_64/bin/aarch64-linux-android30-clang.cmd \
//       -O2 -Wall -Wextra tests/fixtures/src/ndk_probe_aarch64.c \
//       -o tests/fixtures/ndk_probe_aarch64.elf -ldl

#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static __thread int tls_counter = 5;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static int shared_counter = 0;

static void* worker(void* arg) {
    intptr_t id = (intptr_t)arg;
    if (tls_counter != 5) return (void*)1;
    for (int i = 0; i < 100; i++) {
        tls_counter++;
        pthread_mutex_lock(&lock);
        shared_counter++;
        pthread_mutex_unlock(&lock);
    }
    if (tls_counter != 105) return (void*)1;
    return (void*)(id + 10);
}

static int file_contains(const char* path, const char* needle) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    char* buf = (char*)malloc(128 * 1024);
    if (!buf) {
        close(fd);
        return 0;
    }
    size_t len = 0;
    while (len < 128 * 1024 - 1) {
        ssize_t n = read(fd, buf + len, 128 * 1024 - 1 - len);
        if (n <= 0) break;
        len += (size_t)n;
    }
    buf[len] = '\0';
    int found = strstr(buf, needle) != NULL;
    free(buf);
    close(fd);
    return found;
}

int main(void) {
    // malloc/stdio.
    char* s = (char*)malloc(128);
    if (!s) return 661;
    if (snprintf(s, 128, "%s-%d", "hb", 30) != 5 || strcmp(s, "hb-30") != 0)
        return 662;
    free(s);

    // TLS da thread principal.
    if (tls_counter != 5) return 663;
    tls_counter += 2;
    if (tls_counter != 7) return 664;

    // Duas threads reais, TLS proprio e mutex compartilhado.
    pthread_t th[2];
    for (intptr_t i = 0; i < 2; i++) {
        if (pthread_create(&th[i], NULL, worker, (void*)i) != 0) return 665;
    }
    for (intptr_t i = 0; i < 2; i++) {
        void* rv = NULL;
        if (pthread_join(th[i], &rv) != 0) return 666;
        if ((intptr_t)rv != i + 10) return 667;
    }
    if (shared_counter != 200) return 668;
    if (tls_counter != 7) return 669;

    // dlopen/dlsym de biblioteca real do sysroot AOSP.
    void* z = dlopen("libz.so", RTLD_NOW);
    if (!z) return 670;
    const char* (*zver)(void) = (const char* (*)(void))dlsym(z, "zlibVersion");
    if (!zver) return 671;
    const char* v = zver();
    if (!v || strncmp(v, "1.2.11", 6) != 0) return 672;
    dlclose(z);

    // /proc/self/maps coerente com as bibliotecas carregadas.
    if (!file_contains("/proc/self/maps", "libc.so")) return 673;
    if (!file_contains("/proc/self/maps", "r-xp")) return 674;
    if (!file_contains("/proc/self/status", "Name:")) return 675;
    char exe[256];
    ssize_t el = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
    if (el <= 0) return 676;
    exe[el] = '\0';
    if (!strstr(exe, "linker64") && !strstr(exe, "probe")) return 677;

    // VFS do sysroot via stdio.
    if (!file_contains("/system/build.prop", "ro.build.version.sdk=30"))
        return 678;

    puts("ndk ok");
    return 66;
}
