# 📡 VulnOps Center

> Une chaîne locale de gestion des vulnérabilités, testée sur **Metasploitable 2** :
> on scanne la machine, on centralise les résultats, on calcule un risque
> **Vraisemblance × Impact**, puis on pilote la remédiation jusqu'à la vérification.

![Cible](https://img.shields.io/badge/cible-Metasploitable%202-orange)
![Scan](https://img.shields.io/badge/scan-Nmap%20%2B%20OpenVAS-blue)
![Risque](https://img.shields.io/badge/risque-matrice%205×5-red)
![LLM](https://img.shields.io/badge/LLM-local%20(Ollama)-purple)
![Dashboard](https://img.shields.io/badge/dashboard-Angular%2019-teal)

<p align="center">
  <img src="docs/overview-demo.png" alt="Vue d'ensemble du dashboard (données de démonstration)" width="95%">
  <br><sub>Vue d'ensemble du dashboard, affichée ici avec des <b>données de démonstration</b>.</sub>
</p>

---

## La boucle en 5 temps

```text
 ┌─────────┐   ┌──────────────┐   ┌──────────────────┐   ┌──────────────┐   ┌─────────────┐
 │  SCAN   │──▶│ CENTRALISER  │──▶│ PRIORISER (IA)   │──▶│  REMÉDIER    │──▶│  VÉRIFIER   │
 │ Nmap    │   │ DefectDojo   │   │ matrice L × I    │   │ tickets SLA  │   │ re-scan     │
 │ OpenVAS │   │ API v2       │   │ + plan LLM local │   │ P1 7 j …     │   │ superviseur │
 └─────────┘   └──────────────┘   └──────────────────┘   └──────────────┘   └─────────────┘
      ▲                                                                             │
      └─────────────────────────── Metasploitable 2 (192.168.56.101) ◀──────────────┘
```

| Couche | Dossier | Contenu |
|---|---|---|
| Scan | `scanners/`, `openvas/`, `orchestrator/` | Nmap + vulners et OpenVAS (Greenbone Community Edition) |
| Centralisation | `scripts/` | import dans DefectDojo, inventaire |
| Moteur de risque | `ai-engine/service/` | FastAPI : facteurs, matrice de risque, plan de remédiation par LLM local, note `[VOC-AI]` dans DefectDojo |
| Pilotage | `dashboard/` | Angular (frontend), Node/Express (backend), `security-runner` (lance les scans), tickets |

---

## 🎯 La cible : Metasploitable 2

[Metasploitable 2](https://sourceforge.net/projects/metasploitable/) est une VM Linux
volontairement vulnérable, publiée par Rapid7 pour l'entraînement. Le pipeline est
réglé pour ses services les plus connus :

| Port | Service | Pourquoi c'est grave |
|---|---|---|
| 21 | vsftpd 2.3.4 | version piégée : porte dérobée qui ouvre un shell |
| 445 | Samba 3.0.20 | CVE-2007-2447 (`username map script`) : exécution de commandes |
| 1524 | ingreslock | shell root déjà ouvert sur le réseau |
| 3306 / 5432 | MySQL / PostgreSQL | comptes par défaut ou sans mot de passe |
| 3632 | distccd | CVE-2004-2687 : exécution de commandes |
| 6667 | UnrealIRCd 3.2.8.1 | version piégée : porte dérobée |
| 8180 | Tomcat | console manager avec identifiants par défaut |
| 23, 512-514 | Telnet, r-services | authentification en clair |

Ces ports sont classés « sensibles » dans le facteur d'exposition, et chaque service a
une fiche de remédiation de référence que le LLM reformule sans inventer de version.

> ⚠️ Metasploitable 2 ne doit **jamais** être joignable depuis Internet. Utilisez un
> réseau « host-only » (VirtualBox) ou un LAN isolé.

---

## 🧮 Le calcul du risque (`matrix-v3`)

Au lieu d'une somme pondérée, le moteur sépare deux questions puis les combine.

**1. Quelle est la probabilité qu'on l'exploite ?**
```text
Vraisemblance = 0,6 × exploitabilité + 0,4 × exposition réseau        (0-10)
```
**2. Que perd-on si c'est exploité ?**
```text
Impact = CVSS × (0,5 + 0,05 × criticité de l'actif)                   (0-10)
```
**3. Score et priorité**
```text
Score    = √(Vraisemblance × Impact)                                  (0-10)
Matrice  = niveau V (1-5) × niveau I (1-5)  →  P1 ≥ 20 · P2 ≥ 12 · P3 ≥ 6 · P4
```

La moyenne géométrique fait qu'une vulnérabilité doit être **à la fois** atteignable
**et** dommageable pour monter : un CVSS 10 sur un service injoignable ne passe plus
devant une porte dérobée exposée.

**Garde-fous** appliqués après la matrice :
- porte dérobée, bind shell ou CVE du catalogue CISA KEV sur un port exposé : **toujours P1** ;
- CVSS ≥ 9 : jamais en dessous de **P2** ;
- résultat informatif : score plafonné à 3,9 et **P4**.

| Facteur | Source |
|---|---|
| Exploitabilité | KEV ou porte dérobée (10), accès sans authentification (9), exploit public (8,5), EPSS, CVE connue (4) |
| Exposition | port sensible de la liste Metasploitable (9), autre service réseau (6), pas de port (3) |
| CVSS | champ DefectDojo, sévérité OpenVAS, ou à défaut le libellé de sévérité |
| Criticité de l'actif | `ai-engine/data/asset_criticality.json` ou criticité du produit DefectDojo |

Exemple : vsftpd 2.3.4 (CVSS 7,5, actif de criticité moyenne) donne V = 9,6 (niveau 5)
et I = 5,62 (niveau 3), soit une case 15 (P2), relevée en **P1** par le garde-fou
« porte dérobée ». Score : √(9,6 × 5,62) = **7,35**.

Un modèle Random Forest optionnel (`tools/train_model.py`) peut remplacer la priorité de
la matrice s'il fait au moins aussi bien sur des résultats classés à la main.

---

## 🖥️ Le dashboard

Thème sombre « salle d'opérations », navigation en barre du haut et bandeau de cible permanent.

- **Overview** : jauge de posture, alerte active, matrice de risque 5×5 cliquable,
  couloirs de priorité P1 à P4, ruban de sévérité et « hit list » des dix résultats les plus risqués.
- **Findings**, **Tickets** (workflow de remédiation avec SLA), **Attack surface** (services par port),
  **AI triage**, **Scans** (lancer Nmap ou OpenVAS sur la cible), **Analytics**, **Reports**, **Settings**.
- Chaque fiche explique sa position dans la matrice (V × I) et les facteurs utilisés.

---

## 🚀 Mise en route

### Prérequis
- Docker et Docker Compose
- DefectDojo en local (`http://localhost:8080`)
- Greenbone Community Edition (`openvas/docker-compose.yml`)
- Metasploitable 2 sur un réseau isolé
- 8 à 12 Go de RAM pour Ollama et `phi3:mini` sur CPU

### Configuration
Les secrets restent dans des fichiers `.env`, **jamais versionnés** :

```bash
cp .env.example .env                                     # DefectDojo, OpenVAS, IP de la cible, clé du moteur
cp dashboard/backend/.env.example dashboard/backend/.env
cp dashboard/frontend/.env.example dashboard/frontend/.env
cp ai-engine/data/asset_criticality.example.json ai-engine/data/asset_criticality.json
```

Renseignez `METASPLOITABLE_IP` (par défaut `192.168.56.101`) et remplacez les valeurs `replace-with-...`.

### Démarrage
```bash
# moteur de risque + LLM local
cd ai-engine
docker build --network=host -t ai-engine-ai-engine ./service
docker compose up -d
docker exec vulnops-ollama ollama pull phi3:mini

# dashboard (frontend, backend, security-runner)
cd ../dashboard
docker compose up -d --build
```

- Dashboard : http://localhost:4200
- API du moteur : http://127.0.0.1:8000/docs

### Premier scan de la cible
Depuis la page **Scans**, ou en ligne de commande :

```bash
python3 scripts/scan_and_import.py 192.168.56.101 21,22,23,139,445,1524,3306,3632,5432,5900,6667,8180 "Metasploitable2 Scan"
```

Le dépôt ne contient aucun résultat de scan : ils sont produits par votre propre laboratoire.

---

## ✅ Tests

```bash
cd ai-engine/service && python -m pytest -q     # facteurs, matrice, garde-fous, notes, API
cd dashboard/backend && npm test                # KPI, matrice 5×5, tickets
cd dashboard/frontend && npx ng build           # compilation Angular
```

## 🔒 Sécurité

- Tous les ports sont liés à `127.0.0.1` : l'outil est prévu pour un laboratoire local.
- Aucun `.env`, token ou mot de passe n'est commité (voir `.gitignore`).
- Le LLM tourne en local (Ollama) : aucune donnée de scan ne part vers une API cloud.
- Ne scannez que des machines dont vous avez l'autorisation.
