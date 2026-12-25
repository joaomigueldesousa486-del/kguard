#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

#define MEM_VER "1.0.0-MEMGUARD"

void definir_teto_memoria(long megabytes) {
    if (megabytes <= 0) return;
    rlim_t bytes = (rlim_t)megabytes * 1024ULL * 1024ULL;
    struct rlimit rl = { .rlim_cur = bytes, .rlim_max = bytes };
    if (setrlimit(RLIMIT_AS, &rl) != 0) {
        perror("[KGuard-MemGuard] Aviso RLIMIT_AS");
    }
}

void definir_teto_cpu(long segundos) {
    if (segundos <= 0) return;
    struct rlimit rl = { .rlim_cur = (rlim_t)segundos, .rlim_max = (rlim_t)segundos };
    if (setrlimit(RLIMIT_CPU, &rl) != 0) {
        perror("[KGuard-MemGuard] Aviso RLIMIT_CPU");
    }
}

void definir_teto_arquivos(long max_fd) {
    if (max_fd <= 0) return;
    struct rlimit rl = { .rlim_cur = (rlim_t)max_fd, .rlim_max = (rlim_t)max_fd };
    if (setrlimit(RLIMIT_NOFILE, &rl) != 0) {
        perror("[KGuard-MemGuard] Aviso RLIMIT_NOFILE");
    }
}

int main(int argc, char **argv) {
    if (argc < 5) {
        fprintf(stderr, "Uso: %s <MEM_MB> <CPU_SEC> <politica.kg> <comando> [args...]\n", argv[0]);
        return 1;
    }

    long mem_mb = atol(argv[1]);
    long cpu_sec = atol(argv[2]);
    const char *politica = argv[3];

    definir_teto_memoria(mem_mb);
    definir_teto_cpu(cpu_sec);
    definir_teto_arquivos(64);

    printf("\033[1;35m[KGuard-MemGuard " MEM_VER "]\033[0m Cota Hardware: RAM=%ldMB | CPU=%lds | Repassando ao KGuard...\n",
           mem_mb, cpu_sec);

    char **novo_argv = malloc(sizeof(char *) * (argc - 1));
    if (!novo_argv) return 1;

    novo_argv[0] = "./kguard";
    novo_argv[1] = (char *)politica;
    for (int i = 4; i < argc; i++) {
        novo_argv[i - 2] = argv[i];
    }
    novo_argv[argc - 2] = NULL;

    execv("./kguard", novo_argv);
    perror("[KGuard-MemGuard] Falha ao chamar ./kguard");
    free(novo_argv);
    return 1;
}
