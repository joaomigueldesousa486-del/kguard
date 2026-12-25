#!/data/data/com.termux/files/usr/bin/bash
mkdir -p keys
if [ ! -f keys/kguard_oem_priv.pem ]; then
    openssl genpkey -algorithm Ed25519 -out keys/kguard_oem_priv.pem
    openssl pkey -in keys/kguard_oem_priv.pem -pubout -out keys/kguard_oem_pub.pem
    echo "[KGuard Seal] Par de chaves Ed25519 gerado em keys/"
fi
TARGET="${1:-policies/demo.kg}"
openssl pkeyutl -sign -inkey keys/kguard_oem_priv.pem -rawin -in "$TARGET" -out "${TARGET}.sig"
openssl pkeyutl -sign -inkey keys/kguard_oem_priv.pem -rawin -in ./kguard -out ./kguard.sig
echo "[KGuard Seal] Assinatura Ed25519 aplicada em ${TARGET}.sig e kguard.sig"
