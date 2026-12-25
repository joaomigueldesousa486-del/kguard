#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAX_SERVICES 16

typedef struct {
    char nome[64];
    char politica[256];
    char binario[256];
} Servico;

void iniciar_servico(Servico *s) {
    pid_t pid = fork();
    if (pid == 0) {
        printf("\033[1;36m[KGuard-Init]\033[0m Iniciando servico '%s' sob politica '%s'\n", s->nome, s->politica);
        execl("./kguard", "./kguard", s->politica, s->binario, (char *)NULL);
        perror("[KGuard-Init] Falha ao iniciar servico");
        _exit(1);
    }
}

int main(int argc, char **argv) {
    const char *cfg_path = (argc > 1) ? argv[1] : "policies/system_boot.conf";
    FILE *f = fopen(cfg_path, "r");
    if (!f) {
        perror("[KGuard-Init] Arquivo de boot nao encontrado");
        return 1;
    }

    printf("\033[1;32m[KGuard-Init v1.0]\033[0m Assumindo controle de inicializacao do sistema...\n");

    Servico lista[MAX_SERVICES];
    int count = 0;
    char linha[512];

    while (fgets(linha, sizeof(linha), f) && count < MAX_SERVICES) {
        linha[strcspn(linha, "\r\n")] = 0;
        if (linha[0] == '#' || strlen(linha) < 3) continue;
        if (sscanf(linha, "%63[^|]|%255[^|]|%255[^\n]", lista[count].nome, lista[count].politica, lista[count].binario) == 3) {
            iniciar_servico(&lista[count]);
            count++;
        }
    }
    fclose(f);

    printf("\033[1;32m[KGuard-Init]\033[0m %d servicos isolados ativos. Monitorando...\n", count);
    while (wait(NULL) > 0);
    printf("\033[1;33m[KGuard-Init]\033[0m Todos os servicos encerrados.\n");
    return 0;
}
