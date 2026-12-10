#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Salvatore Lombardo (TerraSource)
# ==============================================================================
# Omnia-Network - 1-Click Installer (Docker, self-hosted; open source, AGPL-3.0)
# ==============================================================================
# Installs and launches Omnia-Network central server or edge probe in seconds.
# Supported OS: Ubuntu, Debian, Rocky, RHEL, CentOS, AlmaLinux, macOS
# ==============================================================================

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
BLUE='\033[0;34m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

echo -e "${CYAN}"
echo "  ___  __  __ _  _ ___   _        _  _ ___ _____ _      _____  ___ _  __ "
echo " / _ \|  \/  | \| |_ _| /_\      | \| | __|_   _\ \    / / _ \| _ \ |/ / "
echo "| (_) | |\/| | .\` || | / _ \ ____| .\` | _|  | |  \ \/\/ / (_) |   / ' <  "
echo " \___/|_|  |_|_|\_|___/_/ \_\____|_|\_|___| |_|   \_/\_/ \___/|_|_\_|\_\ "
echo "        OPEN SOURCE NETWORK & FLEET MONITORING (AGPL-3.0)                 "
echo -e "${NC}"

echo -e "${BLUE}==>${NC} Verifica ambiente di sistema..."

# 1. Verifica permessi di esecuzione
if [ "$EUID" -ne 0 ] && ! command -v sudo &> /dev/null; then
    echo -e "${RED}[ERRORE]${NC} Questo script richiede permessi di amministratore (root o sudo)."
    exit 1
fi

SUDO_CMD=""
if [ "$EUID" -ne 0 ]; then
    SUDO_CMD="sudo"
fi

# 2. Verifica Docker. Lo script non lo installa: non scarica né esegue script remoti con sudo.
if ! command -v docker &> /dev/null; then
    echo -e "${RED}[ERRORE]${NC} Docker non è installato."
    echo "  Installalo dai pacchetti della tua distribuzione (per esempio: sudo apt install docker.io)"
    echo "  oppure seguendo la documentazione ufficiale: https://docs.docker.com/engine/install/"
    echo "  Poi rilancia questo script."
    exit 1
fi
echo -e "${GREEN}[OK]${NC} Docker già presente: $(docker --version)"

# 3. Verifica Docker Compose
if ! docker compose version &> /dev/null && ! command -v docker-compose &> /dev/null; then
    echo -e "${YELLOW}==>${NC} Installazione plugin Docker Compose..."
    $SUDO_CMD apt-get update && $SUDO_CMD apt-get install -y docker-compose-plugin || true
fi

# 4. Preparazione Directory Dati & Log
INSTALL_DIR="${OMNIA_DIR:-$HOME/omnia-network}"
echo -e "${BLUE}==>${NC} Configurazione directory di installazione in: ${INSTALL_DIR}"
mkdir -p "$INSTALL_DIR/data" "$INSTALL_DIR/logs"

# 5. Configurazione file d'ambiente .env
ENV_FILE="$INSTALL_DIR/.env"
if [ ! -f "$ENV_FILE" ]; then
    echo -e "${BLUE}==>${NC} Generazione configurazione iniziale (.env)..."
    cat <<EOF > "$ENV_FILE"
# Where Omnia listens. Loopback is the safe default: only this computer reaches it.
# To open it to the LAN write 0.0.0.0:8000 (Omnia then serves HTTPS itself).
OMNIA_GATEWAY_ADDR=127.0.0.1:8000
# The folder ./data must belong to this user (docker runs Omnia as it, not as root)
OMNIA_UID=$(id -u)
OMNIA_GID=$(id -g)
OMNIA_ENV=production
DOCKER_CONTAINER=1
EOF
    echo -e "${GREEN}[OK]${NC} File .env generato."
fi

# 6. Avvio dei container
cd "$INSTALL_DIR"
if [ -f "backend/deploy/docker-compose.yml" ]; then
    echo -e "${BLUE}==>${NC} Avvio container Omnia-Network via Docker Compose..."
    $SUDO_CMD docker compose --env-file "$ENV_FILE" -f backend/deploy/docker-compose.yml up -d
else
    echo -e "${BLUE}==>${NC} Avvio container Omnia-Network da Docker Hub / Registry..."
    $SUDO_CMD docker run -d \
        --name omnia-network \
        --restart unless-stopped \
        --network host \
        --user "$(id -u):$(id -g)" \
        --cap-add NET_RAW \
        --env-file "$ENV_FILE" \
        -v "$INSTALL_DIR/data:/app/data" \
        -v "$INSTALL_DIR/logs:/app/logs" \
        omnia-network:latest || true
fi

# 7. Rilevamento IP Host
LISTEN_ADDR=$(grep -E '^OMNIA_GATEWAY_ADDR=' "$ENV_FILE" | tail -1 | cut -d= -f2)
LISTEN_ADDR="${LISTEN_ADDR:-127.0.0.1:8000}"
SERVER_IP="${LISTEN_ADDR%:*}"
if [ "$SERVER_IP" = "0.0.0.0" ]; then
    SERVER_IP=$(hostname -I 2>/dev/null | awk '{print $1}' || echo "127.0.0.1")
fi
SERVER_PORT="${LISTEN_ADDR##*:}"

echo ""
echo -e "${GREEN}==============================================================================${NC}"
echo -e "${GREEN}  🎉 INSTALLAZIONE COMPLETATA CON SUCCESSO! OMNIA-NETWORK È ATTIVO.          ${NC}"
echo -e "${GREEN}==============================================================================${NC}"
echo ""
echo -e "  🌐 Accedi alla Web Dashboard all'indirizzo:"
echo -e "     ${CYAN}https://${SERVER_IP}:${SERVER_PORT}${NC}"
echo "     Il certificato è firmato dalla CA locale di Omnia: al primo accesso il browser avvisa."
echo "     (Con OMNIA_HTTPS=off l'indirizzo è http://.)"
echo ""
echo -e "  🏢 Per collegare magazzini periferici (Magazzino 2, 3, ecc.):"
echo -e "     Esegui nella sede periferica il container leggero della sonda:"
echo -e "     ${YELLOW}docker run -d --name omnia-probe --network host -e OMNIA_SERVER_URL=\"http://${SERVER_IP}:${SERVER_PORT}\" -e SITE_NAME=\"Magazzino 2\" omnia-edge-probe${NC}"
echo "     La sonda usa http:// perché non si fida ancora del certificato locale di Omnia:"
echo "     il suo traffico non è cifrato, usala solo su una VPN o una rete fidata."
echo ""
echo -e "${GREEN}==============================================================================${NC}"
