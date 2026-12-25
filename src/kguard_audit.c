#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define AUDIT_VER "1.0.0-AUDITOR"

typedef struct {
    int total_politicas;
    int assinadas_ok;
    int falhas_assinatura;
    int alertas_risco;
    int total_regras;
} ResumoAuditoria;

int checar_assinatura_arquivo(const char *caminho) {
    char sig[512];
    snprintf(sig, sizeof(sig), "%s.sig", caminho);
    if (access("keys/kguard_oem_pub.pem", R_OK) != 0) return -2;
    if (access(sig, R_OK) != 0) return -1;

    pid_t pid = fork();
    if (pid == 0) {
        int dn = open("/dev/null", O_WRONLY);
        if (dn >= 0) { dup2(dn, 1); dup2(dn, 2); close(dn); }
        execlp("openssl", "openssl", "pkeyutl", "-verify", "-pubin",
               "-inkey", "keys/kguard_oem_pub.pem", "-rawin",
               "-in", caminho, "-sigfile", sig, (char *)NULL);
        _exit(127);
    }
    int st = 0;
    waitpid(pid, &st, 0);
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -3;
}

void auditar_politica(const char *caminho, FILE *relatorio, ResumoAuditoria *res) {
    FILE *f = fopen(caminho, "r");
    if (!f) return;

    res->total_politicas++;
    int has_lock = 0, has_net = 0, has_vfs = 0, has_limit = 0;
    int linhas_validas = 0, linhas_invalidas = 0;
    char l[512];

    while (fgets(l, sizeof(l), f)) {
        l[strcspn(l, "\r\n")] = 0;
        if (l[0] == '#' || strlen(l) == 0) continue;

        if (!strcmp(l, "SYS:LOCK")) { has_lock = 1; linhas_validas++; }
        else if (!strcmp(l, "NET:ALLOW")) { has_net = 1; linhas_validas++; }
        else if (!strcmp(l, "LIMIT:STRICT")) { has_limit = 1; linhas_validas++; }
        else if (!strcmp(l, "NS:ISOLATE")) { linhas_validas++; }
        else if (!strncmp(l, "R:", 2) || !strncmp(l, "RW:", 3)) { has_vfs = 1; linhas_validas++; }
        else { linhas_invalidas++; }
    }
    fclose(f);
    res->total_regras += linhas_validas;

    int sig_st = checar_assinatura_arquivo(caminho);
    const char *sig_txt = "SEM_ASSINATURA";
    if (sig_st == 0) { sig_txt = "ED25519_VALIDA"; res->assinadas_ok++; }
    else if (sig_st == -3) { sig_txt = "ADULTERADA_ALERTA"; res->falhas_assinatura++; }

    int risco = 0;
    if (!has_lock) risco++;
    if (has_net && !has_vfs) risco++;
    if (linhas_invalidas > 0) risco++;
    res->alertas_risco += risco;

    fprintf(relatorio, "Politica: %-35s | Regras: %2d | Sig: %-17s | Risco: %s\n",
            caminho, linhas_validas, sig_txt,
            risco == 0 ? "BAIXO (SEGURO)" : "MEDIO/ALTO (REVISAR)");

    printf("  -> %-32s | Regras: %2d | Sig: %-16s | Risco: %d\n",
           caminho, linhas_validas, sig_txt, risco);
}

void varrer_diretorio(const char *dir_path, FILE *relatorio, ResumoAuditoria *res) {
    DIR *d = opendir(dir_path);
    if (!d) return;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.') continue;
        char full[512];
        snprintf(full, sizeof(full), "%s/%s", dir_path, ent->d_name);
        struct stat st;
        if (stat(full, &st) == 0 && S_ISREG(st.st_mode)) {
            size_t len = strlen(ent->d_name);
            if (len > 3 && !strcmp(ent->d_name + len - 3, ".kg")) {
                auditar_politica(full, relatorio, res);
            }
        }
    }
    closedir(d);
}

int main(void) {
    mkdir("reports", 0755);
    FILE *rel = fopen("reports/audit_summary.txt", "w");
    if (!rel) { perror("Erro ao criar relatorio"); return 1; }

    time_t now = time(NULL);
    fprintf(rel, "====================================================================\n");
    fprintf(rel, "KGUARD ENTERPRISE SECURITY AUDIT REPORT (" AUDIT_VER ")\n");
    fprintf(rel, "Gerado em: %s", ctime(&now));
    fprintf(rel, "====================================================================\n\n");

    printf("\033[1;36m[KGuard-Audit " AUDIT_VER "]\033[0m Iniciando varredura completa das politicas...\n");

    ResumoAuditoria res = {0};
    varrer_diretorio("policies", rel, &res);
    varrer_diretorio("policies/auto", rel, &res);

    fprintf(rel, "\n--------------------------------------------------------------------\n");
    fprintf(rel, "RESUMO EXECUTIVO:\n");
    fprintf(rel, "  Total de Politicas Auditadas : %d\n", res.total_politicas);
    fprintf(rel, "  Total de Regras Ativas       : %d\n", res.total_regras);
    fprintf(rel, "  Assinaturas Ed25519 Validas  : %d\n", res.assinadas_ok);
    fprintf(rel, "  Falhas/Adulteracoes          : %d\n", res.falhas_assinatura);
    fprintf(rel, "  Alertas de Configuracao      : %d\n", res.alertas_risco);
    fprintf(rel, "====================================================================\n");
    fclose(rel);

    printf("\033[1;32m[KGuard-Audit]\033[0m Concluido! %d politicas (%d regras) auditadas. Relatorio salvo em reports/audit_summary.txt\n",
           res.total_politicas, res.total_regras);
    return 0;
}
