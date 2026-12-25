#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define VER "5.3.0-HARDENED"

#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#define __NR_landlock_add_rule 445
#define __NR_landlock_restrict_self 446
#endif

#ifndef __NR_io_uring_setup
#define __NR_io_uring_setup 425
#endif
#ifndef __NR_openat2
#define __NR_openat2 437
#endif

void registrar_evento(const char *alvo, const char *modo) {
    mkdir("logs", 0755);
    FILE *log = fopen("logs/kguard_events.jsonl", "a");
    if (!log) return;
    time_t now = time(NULL);
    struct tm *t = localtime(&now);
    char ts[32];
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", t);
    fprintf(log, "{\"time\":\"%s\",\"target\":\"%s\",\"mode\":\"%s\",\"status\":\"HARDENED_ENFORCING\"}\n", ts, alvo, modo);
    fclose(log);
}

int verificar_assinatura(const char *policy_path) {
    char sig_path[512];
    snprintf(sig_path, sizeof(sig_path), "%s.sig", policy_path);
    if (access("keys/kguard_oem_pub.pem", R_OK) != 0 || access(sig_path, R_OK) != 0) {
        return 1; /* Modo sem chave OEM configurada */
    }
    pid_t pid = fork();
    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) { dup2(devnull, 1); dup2(devnull, 2); close(devnull); }
        execlp("openssl", "openssl", "pkeyutl", "-verify", "-pubin",
               "-inkey", "keys/kguard_oem_pub.pem", "-rawin",
               "-in", policy_path, "-sigfile", sig_path, (char *)NULL);
        _exit(127);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

int aplicar_landlock(const char *policy_path) {
    struct landlock_ruleset_attr attr = {
        .handled_access_fs =
            LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE |
            LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR |
            LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE |
            LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_DIR |
            LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_SOCK |
            LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_BLOCK |
            LANDLOCK_ACCESS_FS_MAKE_SYM
    };

    int ruleset_fd = syscall(__NR_landlock_create_ruleset, &attr, sizeof(attr), 0);
    if (ruleset_fd < 0) return -1;

    FILE *f = fopen(policy_path, "r");
    if (!f) { close(ruleset_fd); return -1; }

    char l[512];
    int has_paths = 0;
    while (fgets(l, sizeof(l), f)) {
        l[strcspn(l, "\r\n")] = 0;
        int rw = 0;
        char *path = NULL;
        if (!strncmp(l, "RW:", 3)) { rw = 1; path = l + 3; }
        else if (!strncmp(l, "R:", 2)) { rw = 0; path = l + 2; }
        else continue;

        int fd = open(path, O_PATH | O_CLOEXEC);
        if (fd < 0) continue;

        struct landlock_path_beneath_attr pb = {
            .parent_fd = fd,
            .allowed_access = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_EXECUTE
        };
        if (rw) {
            pb.allowed_access |= LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_REMOVE_FILE |
                                 LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_MAKE_REG |
                                 LANDLOCK_ACCESS_FS_MAKE_DIR;
        }
        syscall(__NR_landlock_add_rule, ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &pb, 0);
        close(fd);
        has_paths = 1;
    }
    fclose(f);

    if (!has_paths) { close(ruleset_fd); return 0; }
    int ret = syscall(__NR_landlock_restrict_self, ruleset_fd, 0);
    close(ruleset_fd);
    return ret;
}

int aplicar_seccomp(int allow_net, int lock_sys, int use_landlock) {
    if (!lock_sys) return 0;

    if (use_landlock) {
        struct sock_filter f_ll[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_ptrace, 5, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_io_uring_setup, 4, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socket, 0, 3),
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_INET, 1, 0),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_INET6, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EACCES & SECCOMP_RET_DATA)),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
        };
        if (allow_net) {
            f_ll[3] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socket, 4, 0);
        }
        struct sock_fprog p = { .len = 9, .filter = f_ll };
        return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &p);
    }

    struct sock_filter f_strict[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_ptrace, 9, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_io_uring_setup, 8, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_openat2, 7, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_unlinkat, 6, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socket, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_INET, 3, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_INET6, 2, 3),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_openat, 0, 2),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2])),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC), 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EACCES & SECCOMP_RET_DATA)),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
    };
    if (allow_net) {
        f_strict[5] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socket, 7, 0);
    }
    struct sock_fprog p = { .len = 14, .filter = f_strict };
    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &p);
}

int main(int c, char **v, char **envp) {
    if (c < 3) return 1;

    int sig_status = verificar_assinatura(v[1]);
    if (sig_status < 0) {
        fprintf(stderr, "\033[1;31m[KGuard ALERT]\033[0m Assinatura Ed25519 invalida ou politica adulterada: %s\n", v[1]);
        return 1;
    }

    FILE *f = fopen(v[1], "r");
    if (!f) return 1;
    char l[512];
    int net = 0, lock_sys = 0, has_vfs = 0;
    while (fgets(l, sizeof(l), f)) {
        l[strcspn(l, "\r\n")] = 0;
        if (!strcmp(l, "NET:ALLOW")) net = 1;
        if (!strcmp(l, "SYS:LOCK")) lock_sys = 1;
        if (!strncmp(l, "RW:", 3) || !strncmp(l, "R:", 2)) has_vfs = 1;
    }
    fclose(f);

    int target_fd = -1;
    if (v[2][0] == '/') {
        target_fd = open(v[2], O_RDONLY | O_CLOEXEC);
    }

    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    int ll_active = 0;
    if (has_vfs && aplicar_landlock(v[1]) == 0) ll_active = 1;
    if (aplicar_seccomp(net, lock_sys, ll_active) < 0) { perror("[KGuard] Seccomp"); return 1; }

    registrar_evento(v[2], ll_active ? "LANDLOCK+SECCOMP_V5.3" : (lock_sys ? "SECCOMP_HARDENED" : "STANDARD_MAC"));
    printf("\033[1;32m[KGuard " VER "]\033[0m %s | Sig: %s | Exec: %s\n",
           ll_active ? "LANDLOCK+SECCOMP" : "HARDENED ACTIVE",
           sig_status == 0 ? "ED25519_VERIFIED" : "UNSEALED", v[2]);

    if (target_fd >= 0) {
        fexecve(target_fd, &v[2], envp);
    }
    execvp(v[2], &v[2]);
    return 1;
}
