#!/usr/bin/env bash
# Compilation de LibDAQ puis de Snort 3 depuis les sources officielles (Kali Linux).
# Testé avec Snort 3.13.2.0 / LibDAQ 3.0.29.0. Compilation : ~35 min avec 2 Go de RAM.
# Conseil : lancer dans tmux pour survivre à une coupure SSH.
set -euo pipefail

# 1. Dépendances
sudo apt update
sudo apt install -y build-essential cmake autoconf automake libtool pkg-config git flex bison \
  libpcap-dev libpcre2-dev libdumbnet-dev libluajit-5.1-dev libssl-dev zlib1g-dev \
  liblzma-dev libhwloc-dev libhyperscan-dev uuid-dev

mkdir -p ~/snort-src && cd ~/snort-src

# 2. LibDAQ (couche d'acquisition des paquets utilisée par Snort 3)
git clone https://github.com/snort3/libdaq.git
cd libdaq
./bootstrap && ./configure && make && sudo make install
sudo ldconfig
cd ..

# 3. Snort 3 : dernière version stable (tags 3.x.y.z, en écartant les anciens BUILD_xxx)
git clone https://github.com/snort3/snort3.git
cd snort3
LATEST=$(git tag -l '3.*' | sort -V | tail -1)
echo "Version compilée : $LATEST"
git checkout "$LATEST"
./configure_cmake.sh --prefix=/usr/local
cd build
make -j"$(nproc)"
sudo make install
sudo ldconfig

# 4. Vérifications
/usr/local/bin/snort -V
/usr/local/bin/snort --daq-list
