#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define VER "2.0.0-INSTANT-INOTIFY"
#define EVENT_SIZE (sizeof(struct inotify_event))
#define BUF_LEN (1024 * (EVENT_SIZE + 16))

static volatile sig_atomic_t running = 1;

void bloquear_sinal(int sig) {
    printf("\n\033[1;33m[KGuard-Watchdog]\033[0m Sinal %d interceptado e neutralizado!\n", sig);
}

void registrar_alerta_critico(const char *evento, const char *alvo, const char *acao) {
    mkdir("logs", 0755);
    FILE *log = fopen("logs/kguard_events.jsonl", "a");
    if (!log) return;
    time_t now = time(NULL);
    struct tm *t = localtime(&now);
    char ts[32];
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", t);
    fprintf(log, "{\"time\":\"%s\",\"target\":\"%s\",\"event\":\"%s\",\"action\":\"%s\",\"severity\":\"CRITICAL\"}\n",
            ts, alvo, evento, acao);
    fclose(log);
}

int verificar_ed25519(const char *arquivo, const char *assinatura) {
    if (access("keys/kguard_oem_pub.pem", R_OK) != 0) return -1;
    if (access(arquivo, R_OK) != 0 || access(assinatura, R_OK) != 0) return -1;

    pid_t pid = fork();
    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) { dup2(devnull, 1); dup2(devnull, 2); close(devnull); }
        execlp("openssl", "openssl", "pkeyutl", "-verify", "-pubin",
               "-inkey", "keys/kguard_oem_pub.pem", "-rawin",
               "-in", arquivo, "-sigfile", assinatura, (char *)NULL);
        _exit(127);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

int main(int argc, char **argv) {
    const char *policy = (argc > 1) ? argv[1] : "policies/demo.kg";
    char policy_sig[512];
    snprintf(policy_sig, sizeof(policy_sig), "%s.sig", policy);

    prctl(PR_SET_DUMPABLE, 0);
    signal(SIGINT, bloquear_sinal);
    signal(SIGTERM, bloquear_sinal);
    signal(SIGHUP, bloquear_sinal);

    if (verificar_ed25519("./kguard", "./kguard.sig") != 0 ||
        verificar_ed25519(policy, policy_sig) != 0) {
        fprintf(stderr, "\033[1;31m[BOOT FAIL]\033[0m Integridade inicial invalida! Assine com kguard-seal.sh antes.\n");
        return 1;
    }

    int fd = inotify_init1(IN_CLOEXEC);
    if (fd < 0) {
        perror("[KGuard-Watchdog] Falha ao iniciar inotify");
        return 1;
    }

    uint32_t mask = IN_MODIFY | IN_ATTRIB | IN_DELETE_SELF | IN_MOVE_SELF | IN_CLOSE_WRITE;
    int wd_bin = inotify_add_watch(fd, "./kguard", mask);
    int wd_pol = inotify_add_watch(fd, policy, mask);
    int wd_sig = inotify_add_watch(fd, policy_sig, mask);
    int wd_key = inotify_add_watch(fd, "keys/kguard_oem_pub.pem", mask);

    if (wd_bin < 0 || wd_pol < 0 || wd_sig < 0 || wd_key < 0) {
        fprintf(stderr, "\033[1;31m[KGuard-Watchdog]\033[0m Erro ao registrar sensores inotify no kernel.\n");
        close(fd);
        return 1;
    }

    printf("\033[1;32m[KGuard-Watchdog " VER "]\033[0m Sensores do Kernel ativos (0ms latency) vigiando '%s'\n", policy);

    char buffer[BUF_LEN];
    while (running) {
        ssize_t length = read(fd, buffer, BUF_LEN);
        if (length < 0) {
            if (errno == EINTR) continue;
            break;
        }

        ssize_t i = 0;
        while (i < length) {
            struct inotify_event *event = (struct inotify_event *)&buffer[i];
            const char *alvo = "DESCONHECIDO";
            if (event->wd == wd_bin) alvo = "./kguard";
            else if (event->wd == wd_pol) alvo = policy;
            else if (event->wd == wd_sig) alvo = policy_sig;
            else if (event->wd == wd_key) alvo = "keys/kguard_oem_pub.pem";

            fprintf(stderr, "\033[1;31m[0ms BREACH DETECTED]\033[0m Alteracao detectada no kernel em: %s (mask=0x%x)\n",
                    alvo, event->mask);
            registrar_alerta_critico("KERNEL_INOTIFY_TAMPER", alvo, "LOCKDOWN_TRIGGERED");

            if (verificar_ed25519("./kguard", "./kguard.sig") != 0 ||
                verificar_ed25519(policy, policy_sig) != 0) {
                fprintf(stderr, "\033[1;31m[LOCKDOWN]\033[0m Assinatura Ed25519 violada! Encerrando operacao segura.\n");
                close(fd);
                return 2;
            }
            i += EVENT_SIZE + event->len;
        }
    }

    close(fd);
    return 0;
}
