#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define VER "1.0.0-WATCHDOG"

static volatile sig_atomic_t running = 1;

void ignorar_sinal(int sig) {
    (void)sig;
    printf("\n\033[1;33m[KGuard-Watchdog]\033[0m Tentativa de interrupcao (Sinal %d) bloqueada!\n", sig);
}

void registrar_alerta(const char *motivo, const char *alvo) {
    mkdir("logs", 0755);
    FILE *log = fopen("logs/kguard_events.jsonl", "a");
    if (!log) return;
    time_t now = time(NULL);
    struct tm *t = localtime(&now);
    char ts[32];
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", t);
    fprintf(log, "{\"time\":\"%s\",\"target\":\"%s\",\"mode\":\"WATCHDOG_ALERT\",\"status\":\"%s\"}\n", ts, alvo, motivo);
    fclose(log);
}

int validar_ed25519(const char *arquivo, const char *assinatura) {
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

    /* Blindagem de memoria contra ptrace/dump e bloqueio de sinais comuns */
    prctl(PR_SET_DUMPABLE, 0);
    signal(SIGINT, ignorar_sinal);
    signal(SIGTERM, ignorar_sinal);
    signal(SIGHUP, ignorar_sinal);

    printf("\033[1;32m[KGuard-Watchdog " VER "]\033[0m Vigiando integridade de '%s' e './kguard'...\n", policy);

    while (running) {
        if (validar_ed25519("./kguard", "./kguard.sig") != 0) {
            fprintf(stderr, "\033[1;31m[CRITICAL BREACH]\033[0m Binario './kguard' adulterado ou assinatura removida!\n");
            registrar_alerta("BINARY_TAMPERED_LOCKDOWN", "./kguard");
            return 2;
        }
        if (validar_ed25519(policy, policy_sig) != 0) {
            fprintf(stderr, "\033[1;31m[CRITICAL BREACH]\033[0m Politica '%s' adulterada em tempo real!\n", policy);
            registrar_alerta("POLICY_TAMPERED_LOCKDOWN", policy);
            return 2;
        }
        sleep(2);
    }
    return 0;
}
