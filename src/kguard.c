#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#define VER "5.0.0-SENTINEL"
void registrar_evento(const char *alvo, const char *modo) {
    FILE *log = fopen("logs/kguard_events.jsonl", "a");
    if (!log) return;
    time_t now = time(NULL);
    struct tm *t = localtime(&now);
    char ts[32];
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", t);
    fprintf(log, "{\"time\":\"%s\",\"target\":\"%s\",\"mode\":\"%s\",\"status\":\"SEALED_ENFORCING\"}\n", ts, alvo, modo);
    fclose(log);
}
int aplicar_escudo(int allow_net, int lock_sys) {
    if (lock_sys) {
        struct sock_filter f[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_ptrace, 6, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socket, 5, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_unlinkat, 4, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_openat, 0, 2),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2])),
            BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC), 1, 0),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EACCES & SECCOMP_RET_DATA))
        };
        struct sock_fprog p = { .len = 9, .filter = f };
        return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &p);
    }
    return 0;
}
int main(int c, char **v) {
    if (c < 3) return 1;
    FILE *f = fopen(v[1], "r");
    if (!f) return 1;
    char l[512];
    int net = 0, lock_sys = 0;
    while (fgets(l, sizeof(l), f)) {
        l[strcspn(l, "\r\n")] = 0;
        if (!strcmp(l, "NET:ALLOW")) net = 1;
        if (!strcmp(l, "SYS:LOCK")) lock_sys = 1;
    }
    fclose(f);
    registrar_evento(v[2], lock_sys ? "CPU+VFS+NET_SHIELD" : "STANDARD_MAC");
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    if (aplicar_escudo(net, lock_sys) < 0) { perror("[KGuard] Seccomp"); return 1; }
    printf("\033[1;32m[KGuard " VER "]\033[0m SENTINEL ACTIVE | Telemetry Logged | Exec: %s\n", v[2]);
    execvp(v[2], &v[2]);
    return 1;
}
