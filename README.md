<div align="center">

# 🛡️ KGuard — Kernel Guard
### *Invisible Footprint. Unbreakable Defense.*

**Ultra-Lightweight (7.5 KB) • Zero Background RAM • Cryptographically Signed (Ed25519)**

[![Architecture](https://shields.io)]()
[![Footprint](https://shields.io)]()
[![Security](https://shields.io)]()

*Engineered to protect constrained hardware, IoT ecosystems, and custom Android devices where traditional security engines are too heavy or complex.*

</div>

---

## ✨ Why KGuard?

Modern devices need ironclad security without sacrificing battery life, memory, or manufacturing speed. **KGuard** eliminates the complexity of legacy policy systems by sealing processes directly inside the Linux Kernel using **Seccomp-BPF** and **Landlock VFS**—then vanishing from user-space memory via `execvp`.

* ⚡ **Featherweight Core (7.5 KB):** Smaller than an app icon, leaving **0 KB** of persistent daemon RAM overhead.
* 🔒 **Hardware & CPU Shield (`SYS:LOCK`):** Intercepts unauthorized write calls at the syscall boundary, protecting `/sys/devices/system/cpu` and critical hardware nodes from tampering.
* 🌐 **Instant Air-Gap Isolation:** Automatically blocks unauthorized network socket creation (`AF_INET`) for offline-first firmware services.
* 🧬 **Modular Evolution (`kguard-evolve`):** Stack independent security layers (`modules/*.mod`) into a unified, tamper-proof master policy.
* 🔏 **Cryptographic Trust (`Ed25519`):** Every release and policy is sealed with a digital fingerprint (`kguard.sig` + `KGUARD_FINGERPRINT.cert`), ensuring OEM-grade authenticity.

---

## 🚀 Live Kernel Enforcement Proof (ARM64)

```text
# 1. Authorized hardware telemetry read (ALLOWED)
[KGuard 4.2.0-CPU-SHIELD] CPU/SYS SHIELD ATIVO | Exec: cat /sys/devices/system/cpu/online
0-7

# 2. Unauthorized CPU core modification attempt (BLOCKED AT KERNEL)
[KGuard 4.2.0-CPU-SHIELD] CPU/SYS SHIELD ATIVO | Exec: sh -c 'echo 0 > /sys/devices/system/cpu/cpu3/online'
sh: 1: cannot create /sys/devices/system/cpu/cpu3/online: Permission denied
```

---

<div align="center">

**Built with precision by João Miguel**  
*Securing the future of Embedded Linux & Android hardware.*

</div>
