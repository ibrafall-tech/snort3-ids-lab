# Snort 3 IDS Lab : détection d'intrusion réseau

> Déploiement d'un capteur **Snort 3.13** compilé depuis les sources (LibDAQ + Snort), écriture de quatre règles locales et validation face à quatre attaques : ping ICMP, scan SYN, brute force SSH et injection SQL.

Projet réalisé dans le cadre de la formation **Cybersécurité, Promotion 1, Orange Digital Center / Sonatel Academy**.

> ⚠️ **Avertissement.** Projet **pédagogique**. Les attaques sont lancées dans un réseau interne VirtualBox **isolé**, contre une machine volontairement vulnérable (Metasploitable 2). Ne reproduisez ces manipulations que dans votre propre lab.

---

## 📄 Le rapport complet

👉 **[Lire le rapport technique (RAPPORT.md)](RAPPORT.md)** : compilation, configuration, règles, scénarios, difficultés et limites.

---

## En une image

![Scan SYN détecté par Snort](captures/08-scan-syn-alertes.png)

À droite, nmap scanne Metasploitable. À gauche, Snort lève l'alerte `LAB Scan de ports SYN` pour chaque paquet au-delà du seuil.

## Topologie

| Machine | Rôle | Interface | IP |
|---|---|---|---|
| Kali Linux | Capteur Snort 3 + attaquant | eth1 | 10.10.10.20 |
| Metasploitable 2 | Cible vulnérable | eth0 | 10.10.10.30 |

Réseau interne VirtualBox `ODC-RedTeam` (`10.10.10.0/24`), isolé du réseau personnel.

## Les règles

| SID | Attaque | Notion illustrée |
|---|---|---|
| 1000001 | Ping ICMP | En-tête simple, `itype:8` |
| 1000002 | Scan de ports SYN | `flags:S` + `detection_filter` (20 SYN / 5 s) |
| 1000003 | Brute force SSH | `detection_filter` (5 connexions / 60 s vers le port 22) |
| 1000004 | Injection SQL dans l'URI | Règle de service `alert http` + *sticky buffer* `http_uri` |

👉 [`rules/local.rules`](rules/local.rules)

## Résultats

| Scénario | Outil | Alerte |
|---|---|---|
| Ping | `ping -c 4` | ✅ SID 1000001 × 4 |
| Scan SYN | `nmap -sS -Pn -T4` | ✅ SID 1000002 (rafale) |
| Brute force SSH | `medusa` | ✅ SID 1000003 |
| Injection SQL | `curl ".../?id=1 UNION SELECT 1,2,3"` | ✅ SID 1000004 |

## Contenu du dépôt

```
.
├── RAPPORT.md                Le rapport technique complet
├── README.md                 Ce fichier
├── rules/
│   └── local.rules           Les 4 règles de détection
├── config/
│   └── snort.lua.diff        La modification de HOME_NET
├── scripts/
│   ├── install-snort3.sh     Compilation LibDAQ + Snort 3 depuis les sources
│   └── scenarios.sh          Les 4 scénarios d'attaque
└── captures/                 Les captures d'écran du rapport
```

## Reproduire le lab

```bash
# 1. Compiler Snort 3 (~35 min, dans tmux de préférence)
./scripts/install-snort3.sh

# 2. Configurer
sudo ethtool -K eth1 gro off lro off
sudo sed -i "s|^HOME_NET = 'any'|HOME_NET = '10.10.10.0/24'|" /usr/local/etc/snort/snort.lua
sudo mkdir -p /usr/local/etc/rules && sudo cp rules/local.rules /usr/local/etc/rules/

# 3. Valider puis lancer
snort -c /usr/local/etc/snort/snort.lua -R /usr/local/etc/rules/local.rules -T
sudo /usr/local/bin/snort -c /usr/local/etc/snort/snort.lua -R /usr/local/etc/rules/local.rules -i eth1 -A alert_fast -k none

# 4. Dans un autre terminal (un scénario à la fois : ping, scan, brute ou sqli)
./scripts/scenarios.sh ping
```

## Leçons retenues

- **GRO/LRO et checksums.** Sur une VM, il faut désactiver GRO/LRO et passer `-k none`, sinon Snort voit des paquets fusionnés ou « invalides ».
- **Outils modernes contre cibles anciennes.** Hydra (libssh) refuse les algorithmes MAC de 2008 de Metasploitable ; Medusa, lui, passe.
- **`sudo` et le PATH.** Snort s'installe dans `/usr/local/bin`, que `sudo` ne voit pas toujours : utiliser le chemin complet.
- **IDS ≠ IPS.** Snort détecte ici sans bloquer ; le passage en mode inline (`afpacket`) serait l'étape suivante.

## Projets liés

- 🛡️ [suricata-ids-lab](https://github.com/ibrafall-tech/suricata-ids-lab) : les mêmes scénarios avec Suricata 8, et une comparaison des deux outils
- 📊 [wazuh-siem-lab](https://github.com/ibrafall-tech/wazuh-siem-lab) : supervision SIEM avec Wazuh
- 🔍 [dll-hijacking-dfir](https://github.com/ibrafall-tech/dll-hijacking-dfir) : DLL hijacking, exploitation et analyse DFIR

## Auteur

**Ibrahima FALL**, formation Cybersécurité, Orange Digital Center / Sonatel Academy

## Licence

[MIT](LICENSE)
