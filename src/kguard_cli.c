#define _GNU_SOURCE
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CTL_VER "1.0.0-MASTER-CTL"

int contar_arquivos_kg(const char *dir) {
    DIR *d = opendir(dir);
    if (!d) return 0;
    int total = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        size_t len = strlen(ent->d_name);
        if (len > 3 && !strcmp(ent->d_name + len - 3, ".kg")) total++;
    }
    closedir(d);
    return total;
}

void mostrar_status(void) {
    printf("\033[1;36m====================================================\033[0m\n");
    printf("\033[1;32m  KGUARD ENTERPRISE SUITE (" CTL_VER ")\033[0m\n");
    printf("\033[1;36m====================================================\033[0m\n");
    printf("  Motor Principal (kguard)      : %s\n", access("./kguard", X_OK) == 0 ? "ATIVO" : "AUSENTE");
    printf("  Watchdog Kernel (inotify)     : %s\n", access("./kguard-watchdog", X_OK) == 0 ? "ATIVO" : "AUSENTE");
    printf("  Auditor de Politicas          : %s\n", access("./kguard-audit", X_OK) == 0 ? "ATIVO" : "AUSENTE");
    printf("  Cota de Hardware (MemGuard)   : %s\n", access("./kguard-memguard", X_OK) == 0 ? "ATIVO" : "AUSENTE");
    printf("  Criptografia Nativa (SHA256)  : %s\n", access("./kguard-hash", X_OK) == 0 ? "ATIVO" : "AUSENTE");
    printf("  Controlador de Boot (Init)    : %s\n", access("./kguard-init", X_OK) == 0 ? "ATIVO" : "AUSENTE");
    printf("  Chave Publica OEM (Ed25519)   : %s\n", access("keys/kguard_oem_pub.pem", R_OK) == 0 ? "CONFIGURADA" : "NAO GERADA");
    printf("  Politicas Oficiais (policies) : %d perfis\n", contar_arquivos_kg("policies"));
    printf("  Politicas Auto-Aprendidas     : %d perfis\n", contar_arquivos_kg("policies/auto"));
    printf("\033[1;36m====================================================\033[0m\n");
}

void mostrar_ajuda(const char *prog) {
    printf("Uso: %s <comando> [opcoes]\n\n", prog);
    printf("Comandos disponiveis:\n");
    printf("  status                      Exibe o painel de integridade da suite KGuard\n");
    printf("  audit                       Executa auditoria completa nas politicas .kg\n");
    printf("  hash <arquivo>              Calcula SHA-256 nativo sem dependencias\n");
    printf("  seal <politica.kg>          Assina politica e binario com Ed25519\n");
    printf("  watch <politica.kg>         Inicia sensor inotify em tempo real (0ms)\n");
    printf("  run <politica.kg> <cmd>     Executa programa dentro da jaula do Kernel\n");
}

int main(int argc, char **argv) {
    if (argc < 2) {
        mostrar_status();
        printf("\n");
        mostrar_ajuda(argv[0]);
        return 0;
    }

    if (!strcmp(argv[1], "status")) {
        mostrar_status();
        return 0;
    }
    if (!strcmp(argv[1], "audit")) {
        execl("./kguard-audit", "./kguard-audit", (char *)NULL);
        perror("Erro ao executar kguard-audit");
        return 1;
    }
    if (!strcmp(argv[1], "hash") && argc >= 3) {
        execl("./kguard-hash", "./kguard-hash", argv[2], (char *)NULL);
        perror("Erro ao executar kguard-hash");
        return 1;
    }
    if (!strcmp(argv[1], "seal")) {
        const char *pol = (argc >= 3) ? argv[2] : "policies/demo.kg";
        execl("./scripts/kguard-seal.sh", "./scripts/kguard-seal.sh", pol, (char *)NULL);
        perror("Erro ao executar kguard-seal.sh");
        return 1;
    }
    if (!strcmp(argv[1], "watch")) {
        const char *pol = (argc >= 3) ? argv[2] : "policies/demo.kg";
        execl("./kguard-watchdog", "./kguard-watchdog", pol, (char *)NULL);
        perror("Erro ao executar kguard-watchdog");
        return 1;
    }
    if (!strcmp(argv[1], "run") && argc >= 4) {
        execv("./kguard", &argv[1]);
        perror("Erro ao executar kguard");
        return 1;
    }

    mostrar_ajuda(argv[0]);
    return 1;
}
