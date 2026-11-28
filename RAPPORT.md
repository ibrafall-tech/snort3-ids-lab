# TP Snort : rapport pratique

**Ibrahima FALL**, formation Cybersécurité, Promotion 1, Orange Digital Center / Sonatel Academy
16 novembre 2026, **Snort 3.13.2.0** (compilé depuis les sources)

---

## Sommaire

1. [Objectif et topologie](#1-objectif-et-topologie)
2. [Installation de Snort 3](#2-installation-de-snort-3)
3. [Configuration](#3-configuration)
4. [Règles de détection locales](#4-règles-de-détection-locales)
5. [Scénarios et résultats](#5-scénarios-et-résultats)
6. [Difficultés rencontrées et solutions](#6-difficultés-rencontrées-et-solutions)
7. [Limites et conclusion](#7-limites-et-conclusion)

---

## 1. Objectif et topologie

L'objectif de ce TP est de déployer un capteur **Snort 3** en mode **IDS** (détection passive), d'écrire des règles de détection locales, puis de vérifier qu'elles se déclenchent face à quatre scénarios d'attaque : ping ICMP, scan de ports, brute force SSH et injection SQL.

Le lab de référence de la formation prévoyait un serveur Ubuntu dédié comme capteur. J'ai choisi d'installer Snort directement sur **Kali Linux**, après l'échec de l'installation d'un Ubuntu Server séparé dans mon VirtualBox. Kali a les ressources et les dépendances nécessaires à la compilation, et le fait d'être capteur ne l'empêche pas de lancer les attaques : Snort, en écoute sur l'interface réseau, voit le trafic sortant comme le trafic entrant.

| Machine | Rôle | Interface | Adresse IP |
|---|---|---|---|
| Kali Linux | Capteur Snort 3 + attaquant | eth1 | 10.10.10.20 |
| Metasploitable 2 | Cible vulnérable | eth0 | 10.10.10.30 |

Les deux machines sont reliées par un réseau interne VirtualBox nommé **ODC-RedTeam**, isolé de mon réseau personnel. Kali garde en parallèle une carte NAT (`eth0`, `10.0.2.15`) pour l'accès à Internet, utile pour télécharger les sources de Snort.

![Adressage de Metasploitable 2](captures/01-metasploitable-reseau.png)

![Interfaces de Kali et ping vers la cible](captures/02-kali-reseau.png)

## 2. Installation de Snort 3

Les dépôts de Kali ne proposent pas la dernière version stable de Snort 3. J'ai donc compilé **Snort 3.13.2.0** à partir des sources officielles publiées par Cisco sur GitHub (script complet : [`scripts/install-snort3.sh`](scripts/install-snort3.sh)) :

1. **Dépendances** : outils de compilation (`build-essential`, `cmake`, `autoconf`, `libtool`…) et bibliothèques utilisées par Snort (libpcap, libpcre2, libdumbnet, LuaJIT, OpenSSL, zlib, lzma, hwloc, Hyperscan).
2. **LibDAQ** : Snort 3 ne capture pas les paquets lui-même. Il passe par LibDAQ (*Data Acquisition Library*), une couche entre le moteur de détection et l'interface réseau. LibDAQ a donc été clonée, compilée et installée avant Snort.
3. **Snort 3** : clonage du dépôt officiel, choix de la dernière version stable (en listant les tags au format `3.x.y.z` et en écartant les anciens tags `BUILD_xxx`), puis compilation avec `configure_cmake.sh` et `make`.

![Configuration CMake de Snort 3](captures/03-compilation-cmake.png)

La compilation a tourné dans une session **tmux**, pour qu'une coupure SSH ne l'interrompe pas. Elle a duré environ **35 minutes** avec les 2 Go de RAM de la machine.

Vérification finale :

```
$ snort -V
Version 3.13.2.0
Using DAQ version 3.0.29.0
Using Hyperscan version 5.4.2
Using libpcap version 1.11.0
Using LuaJIT version 2.1.1761786044
Using OpenSSL 3.6.5
```

`snort --daq-list` confirme que les modules `afpacket`, `pcap`, `dump` et `savefile` sont disponibles : la liaison entre Snort et LibDAQ fonctionne.

![Modules DAQ disponibles](captures/04-daq-list.png)

## 3. Configuration

### Préparation de l'interface réseau

Les cartes réseau, même virtuelles, utilisent des optimisations **GRO** (*Generic Receive Offload*) et **LRO** (*Large Receive Offload*) qui fusionnent plusieurs paquets avant de les remettre au système. Snort ne voit alors plus les paquets tels qu'ils ont circulé, ce qui fausse l'analyse. La documentation recommande de désactiver ces deux fonctions sur l'interface surveillée :

```bash
sudo ethtool -K eth1 gro off lro off
```

GRO est bien passé à `off`. LRO était déjà `off [fixed]` : la carte virtuelle de VirtualBox ne gère pas cette fonction, il n'y avait rien à changer.

### Réseau à protéger (HOME_NET)

Snort se configure avec le fichier `snort.lua`. La variable `HOME_NET` définit le réseau à protéger et sert à distinguer le trafic interne du trafic externe dans les règles. Elle valait `any` par défaut ; je l'ai remplacée par le réseau du lab ([`config/snort.lua.diff`](config/snort.lua.diff)) :

```
HOME_NET = 'any'        →  HOME_NET = '10.10.10.0/24'
EXTERNAL_NET = 'any'    →  (inchangé)
```

`EXTERNAL_NET` reste à `any` : toute adresse hors de `HOME_NET` est considérée comme une source d'attaque potentielle. Une copie du fichier d'origine (`snort.lua.bak`) a été gardée avant toute modification.

![ethtool et modification de HOME_NET](captures/05-ethtool-home-net.png)

## 4. Règles de détection locales

Quatre règles ont été écrites dans un fichier [`local.rules`](rules/local.rules), chacune illustrant une notion différente du langage de règles de Snort 3. Les SID commencent à 1 000 000, plage réservée aux règles locales.

| SID | Attaque détectée | Notion illustrée |
|---|---|---|
| 1000001 | Ping ICMP vers le réseau | Règle simple sur l'en-tête, option `itype` (type ICMP 8 = echo request) |
| 1000002 | Scan de ports SYN | `flags:S` + seuil `detection_filter` : plus de 20 SYN en 5 s depuis une même source |
| 1000003 | Brute force SSH | Seuil `detection_filter` : 5 connexions en 60 s vers le port 22 |
| 1000004 | Injection SQL dans une URL | Règle de service `alert http`, propre à Snort 3, avec le *sticky buffer* `http_uri` |

```
alert icmp any any -> $HOME_NET any ( msg:"LAB Ping ICMP detecte"; itype:8; sid:1000001; rev:1; )

alert tcp any any -> $HOME_NET any ( msg:"LAB Scan de ports SYN"; flags:S;
  detection_filter:track by_src, count 20, seconds 5; sid:1000002; rev:1; )

alert tcp any any -> $HOME_NET 22 ( msg:"LAB Brute-force SSH"; flow:to_server; flags:S;
  detection_filter:track by_src, count 5, seconds 60; sid:1000003; rev:1; )

alert http ( msg:"LAB Injection SQL dans URI"; flow:to_server,established; http_uri;
  content:"union",nocase; content:"select",nocase,distance 0; sid:1000004; rev:1; )
```

![Le fichier local.rules](captures/06-local-rules.png)

La quatrième règle a un en-tête réduit (`alert http`, sans adresse ni port) : c'est une **règle de service**, qui s'applique à tout trafic que Snort identifie comme HTTP, quel que soit le port. La validation (`-T`) a confirmé que cette règle est associée automatiquement aux trois versions du protocole (http, http2, http3).

La validation complète, avant tout lancement sur du trafic réel, s'est terminée sans erreur :

```bash
snort -c /usr/local/etc/snort/snort.lua -R /usr/local/etc/rules/local.rules -T
```

```
Snort successfully validated the configuration (with 0 warnings).
```

![Validation de la configuration](captures/07-validation-config.png)

## 5. Scénarios et résultats

Snort a été lancé en mode IDS sur `eth1`, avec `-k none` pour ignorer les erreurs de somme de contrôle. Sur une VM, le calcul de ces sommes est souvent délégué à la carte réseau, ce qui peut rendre les paquets sortants invalides aux yeux de Snort.

```bash
sudo snort -c /usr/local/etc/snort/snort.lua -R /usr/local/etc/rules/local.rules -i eth1 -A alert_fast -k none
```

Les commandes des quatre scénarios sont regroupées dans [`scripts/scenarios.sh`](scripts/scenarios.sh).

| Scénario | Commande | Règle | Résultat |
|---|---|---|---|
| Ping ICMP | `ping -c 4 10.10.10.30` | 1000001 | ✅ 4 alertes (une par paquet) |
| Scan SYN | `sudo nmap -sS -Pn -T4 10.10.10.30` | 1000002 | ✅ alertes en rafale, seuil largement dépassé |
| Brute force SSH | `medusa -u msfadmin -P pass.txt -h 10.10.10.30 -M ssh` | 1000003 | ✅ 1 alerte |
| Injection SQL | `curl "http://10.10.10.30/?id=1%20UNION%20SELECT%201,2,3"` | 1000004 | ✅ 1 alerte |

### Scénario 1 : ping ICMP

```bash
ping -c 4 10.10.10.30
```

Les quatre requêtes ICMP ont donné quatre alertes :

```
11/16-11:19:16.618276 [**] [1:1000001:1] "LAB Ping ICMP detecte" [**] {ICMP} 10.10.10.20 -> 10.10.10.30
11/16-11:19:17.619763 [**] [1:1000001:1] "LAB Ping ICMP detecte" [**] {ICMP} 10.10.10.20 -> 10.10.10.30
11/16-11:19:18.621041 [**] [1:1000001:1] "LAB Ping ICMP detecte" [**] {ICMP} 10.10.10.20 -> 10.10.10.30
11/16-11:19:19.622894 [**] [1:1000001:1] "LAB Ping ICMP detecte" [**] {ICMP} 10.10.10.20 -> 10.10.10.30
```

### Scénario 2 : scan de ports SYN

```bash
sudo nmap -sS -Pn -T4 10.10.10.30
```

Le scan a exploré une large plage de ports en quelques millisecondes, bien au-delà du seuil (20 SYN en 5 secondes) :

```
11/16-11:19:27.266425 [**] [1:1000002:1] "LAB Scan de ports SYN" [**] {TCP} 10.10.10.20:44365 -> 10.10.10.30:135
11/16-11:19:27.266518 [**] [1:1000002:1] "LAB Scan de ports SYN" [**] {TCP} 10.10.10.20:44365 -> 10.10.10.30:53
11/16-11:19:27.266615 [**] [1:1000002:1] "LAB Scan de ports SYN" [**] {TCP} 10.10.10.20:44365 -> 10.10.10.30:587
...
```

![Alertes de scan (à gauche) et résultat nmap (à droite)](captures/08-scan-syn-alertes.png)

L'option `-Pn` empêche nmap d'envoyer son propre ping de découverte, pour ne pas mélanger les deux scénarios dans les alertes.

### Scénario 3 : brute force SSH

La première tentative, avec **Hydra**, a échoué pour une raison qui montre bien l'âge de Metasploitable 2 : son serveur SSH (de 2008) ne propose que des algorithmes MAC obsolètes (`hmac-md5`, `hmac-sha1`…), que la bibliothèque SSH d'Hydra (libssh) refuse de négocier :

```
[ERROR] could not connect to ssh://10.10.10.30:22 - kex error : no match for method mac algo
client->server: server [hmac-md5,hmac-sha1,...], client [hmac-sha2-256-etm@openssh.com,...]
```

![Échec d'Hydra : incompatibilité des algorithmes MAC](captures/09-hydra-echec-kex.png)

J'ai d'abord autorisé ces anciens algorithmes dans la configuration SSH système de Kali (`/etc/ssh/ssh_config`). Le client `ssh` standard a alors pu négocier avec Metasploitable, mais Hydra n'utilise pas cette configuration : l'échec a persisté.

J'ai donc basculé sur **Medusa**, qui utilise une autre pile SSH et accepte ces anciens algorithmes :

```bash
medusa -u msfadmin -P pass.txt -h 10.10.10.30 -M ssh
```

Les huit tentatives (fichier de 8 mots de passe) se sont enchaînées en moins de 15 secondes, au-delà du seuil (5 connexions en 60 secondes), et ont déclenché l'alerte :

```
11/16-12:12:13.728040 [**] [1:1000003:1] "LAB Brute-force SSH" [**] {TCP} 10.10.10.20:52580 -> 10.10.10.30:22
```

![Medusa et l'alerte brute force SSH](captures/10-medusa-brute-force.png)

### Scénario 4 : injection SQL dans une URI

```bash
curl "http://10.10.10.30/?id=1%20UNION%20SELECT%201,2,3"
```

Le serveur Apache de Metasploitable a répondu normalement (page d'accueil par défaut), et Snort a repéré les mots-clés `union` et `select` dans l'URI :

```
11/16-11:24:34.628903 [**] [1:1000004:1] "LAB Injection SQL dans URI" [**] {TCP} 10.10.10.20:57730 -> 10.10.10.30:80
```

## 6. Difficultés rencontrées et solutions

| Difficulté | Cause | Solution retenue |
|---|---|---|
| Installation d'un Ubuntu Server séparé avortée | Problème de configuration de la VM dédiée | Snort installé sur Kali, à la fois capteur et attaquant |
| Trouver la bonne version de Snort à compiler | Le dépôt contient d'anciens tags `BUILD_xxx` qui faussent le tri | Filtrage des tags sur `3.*` pour ne garder que les versions stables |
| Échec d'Hydra contre le SSH de Metasploitable | libssh (Hydra) refuse les algorithmes MAC obsolètes du serveur SSH de 2008 | Passage à Medusa ; configuration SSH de Kali élargie pour le client `ssh` natif |
| Commande `snort` introuvable malgré une compilation réussie | `sudo` ne reprend pas le `PATH` utilisateur (`/usr/local/bin`) | Chemin complet (`sudo /usr/local/bin/snort`) ou `PATH` mis à jour pour sudo |

## 7. Limites et conclusion

Ce lab a validé toute la chaîne de détection de Snort 3, de l'écriture d'une règle jusqu'à l'alerte, sur quatre familles d'attaques : reconnaissance réseau, scan de ports, brute force applicatif et injection web.

Quelques limites :

- **Mode IDS passif uniquement.** Snort détecte et journalise, mais ne bloque rien. Une protection active demanderait un déploiement en coupure (mode **IPS**, avec le module DAQ `afpacket` déjà disponible).
- **Seuils de lab.** Les valeurs de `detection_filter` ont été choisies pour le lab ; en environnement réel, il faudrait les ajuster pour éviter les faux positifs sur du trafic légitime mais ponctuellement intense.
- **Règle SQLi simple.** Elle ne couvre que `union` + `select` ; des variantes d'évasion (encodage, commentaires SQL, casse) la contourneraient facilement.
- **Outils modernes contre cibles anciennes.** L'incident Hydra/Medusa illustre une limite fréquente en test d'intrusion : il faut parfois adapter l'outillage plutôt que la cible.
