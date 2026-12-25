# 📚 KGuard Policy Library

Biblioteca oficial de perfis de segurança prontos para uso imediato com o motor **KGuard**.

| Perfil | Arquivo | Rede | Escrita no Disco | Caso de Uso Ideal |
| :--- | :--- | :---: | :---: | :--- |
| **Air-Gap Vault** | `01_airgap_vault.kg` | ❌ | ❌ | Calculadoras, leitores offline e ferramentas críticas |
| **Safe Network** | `02_safe_network.kg` | ✅ | ❌ | Ferramentas de consulta web e APIs sem risco de ransomware |
| **Hardware Audit** | `03_hardware_audit.kg` | ❌ | ❌ | Leitura segura de sensores, CPU (`/sys`) e `/proc` |
| **Termux Sandbox** | `04_termux_workspace.kg` | ❌ | Apenas `/tmp` | Isolar scripts externos sem afetar a pasta `home` |
| **OEM Kiosk** | `05_oem_kiosk.kg` | ✅ | Apenas `/data/local/tmp` | Tablets educacionais, totens e dispositivos embarcados |

## Como usar qualquer perfil da biblioteca
```bash
./kguard policies/01_airgap_vault.kg <comando_ou_programa>
```
