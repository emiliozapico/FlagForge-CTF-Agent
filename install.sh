#!/usr/bin/env bash
set -e
echo "[FlagForge] Instalacion basica para Kali"
sudo apt update
sudo apt install -y python3 nmap curl
echo "[OK] Listo. Prueba: python3 flagforge.py --help"
