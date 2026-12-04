# 👁️ Vigie, pilotage des vulnérabilités

<sub>Dépôt <code>vulnops-center</code>. « Vigie » : celle qui fait le guet et signale le danger avant qu'il n'arrive.</sub>

> Une chaîne locale de gestion des vulnérabilités, testée sur **Metasploitable 2** :
> on scanne la machine, on centralise les résultats, on calcule un risque
> **Vraisemblance × Impact**, puis on pilote la remédiation jusqu'à la vérification.

![Cible](https://img.shields.io/badge/cible-Metasploitable%202-orange)
![Scan](https://img.shields.io/badge/scan-Nmap%20%2B%20OpenVAS-blue)
![Risque](https://img.shields.io/badge/risque-matrice%205×5-red)
![LLM](https://img.shields.io/badge/LLM-local%20(Ollama)-purple)
![Dashboard](https://img.shields.io/badge/dashboard-Angular%2019-teal)

<p align="center">
  <img src="docs/overview.png" alt="Tableau de bord Vigie sur le scan OpenVAS de Metasploitable 2" width="95%">
  <br><sub>Tableau de bord alimenté par le vrai scan OpenVAS de Metasploitable 2 fourni dans <code>samples/</code> (58 résultats).</sub>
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
      └─────────────────────────── Metasploitable 2 (192.168.47.129) ◀──────────────┘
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

Dans le laboratoire de référence, la VM tourne sous VMware à l'adresse `192.168.47.129`
(réseau NAT isolé). Changez `METASPLOITABLE_IP` si la vôtre est ailleurs.

> ⚠️ Metasploitable 2 ne doit **jamais** être joignable depuis Internet. Utilisez un
> réseau NAT ou « host-only » isolé.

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
| Exploitabilité | KEV ou porte dérobée (10), faille prouvée par un « Active Check » OpenVAS (9,5), accès sans authentification (9), exploit public (8,5), exécution de code à distance (8), EPSS, CVE connue (4) |
| Exposition | port sensible de la liste Metasploitable (9), autre service réseau (6), pas de port (3) |
| CVSS | champ DefectDojo, sévérité OpenVAS, ou à défaut le libellé de sévérité |
| Criticité de l'actif | `ai-engine/data/asset_criticality.json` ou criticité du produit DefectDojo |

Exemple réel : vsftpd 2.3.4 sur le port 21 (CVSS 9,8, actif de criticité moyenne) donne
V = 0,6 × 10 + 0,4 × 9 = 9,6 (niveau 5) et I = 9,8 × 0,75 = 7,35 (niveau 4), soit la case
20 et la priorité **P1**. Score : √(9,6 × 7,35) = **8,4**.

Un modèle Random Forest optionnel (`tools/train_model.py`) peut remplacer la priorité de
la matrice s'il fait au moins aussi bien sur des résultats classés à la main.

---

## 📊 Résultats sur un vrai scan de Metasploitable 2

Le dépôt contient le rapport OpenVAS complet d'un scan de la VM
(`samples/openvas-metasploitable2.xml`, 58 résultats, scan « Full and fast » de 1 h 22).
On peut le classer hors ligne, sans DefectDojo ni LLM :

```bash
cd ai-engine/service
python -m tools.score_report ../../samples/openvas-metasploitable2.xml --top 10 --markdown
```

| # | Vulnérabilité | Port | CVSS | V × I | Score | Priorité |
|---|---|---|---|---|---|---|
| 1 | Possible Backdoor: Ingreslock | 1524 | 10.0 | 5 × 4 = 20 | 8.49 | **P1** |
| 2 | vsftpd Compromised Source Packages Backdoor - Active Check | 21 | 9.8 | 5 × 4 = 20 | 8.4 | **P1** |
| 3 | Apache Tomcat AJP RCE (Ghostcat) - Active Check | 8009 | 9.8 | 5 × 4 = 20 | 8.27 | **P1** |
| 4 | Distributed Ruby (dRuby/DRb) Multiple RCE | 8787 | 10.0 | 5 × 4 = 20 | 7.94 | **P1** |
| 5 | vsftpd Compromised Source Packages Backdoor - Active Check | 6200 | 9.8 | 5 × 4 = 20 | 7.86 | **P1** |
| 6 | VNC Brute Force Login | 5900 | 9.0 | 5 × 4 = 20 | 7.79 | **P1** |
| 7 | PostgreSQL Default Credentials | 5432 | 9.0 | 5 × 4 = 20 | 7.79 | **P1** |
| 8 | DistCC RCE (CVE-2004-2687) | 3632 | 9.3 | 5 × 4 = 20 | 7.66 | **P1** |
| 9 | TWiki < 4.2.4 Multiple XSS / Command Execution | 80 | 10.0 | 4 × 4 = 16 | 7.35 | **P2** |
| 10 | FTP Brute Force Logins With Default Credentials | 21 | 7.5 | 5 × 3 = 15 | 7.11 | **P2** |

Sur les 58 résultats : **8 P1, 12 P2, 28 P3, 10 P4**. Les portes dérobées et les failles
prouvées passent devant, alors qu'un tri par CVSS seul aurait mis en tête des résultats comme
« Operating System End of Life » (CVSS 10, ici P2). Avec la criticité d'actif par défaut
(moyenne), l'impact plafonne au niveau 4 : déclarez la VM « very high » dans
`asset_criticality.json` pour utiliser toute la matrice.

### Captures du laboratoire

| OpenVAS : rapport du scan | OpenVAS : résultats |
|---|---|
| <img src="docs/lab/01-openvas-rapport.png" width="420"> | <img src="docs/lab/02-openvas-resultats.png" width="420"> |
| **DefectDojo : import OpenVAS** | **DefectDojo : import Nmap** |
| <img src="docs/lab/03-defectdojo-import-openvas.png" width="420"> | <img src="docs/lab/04-defectdojo-import-nmap.png" width="420"> |

---

## 🖥️ Le dashboard

Thème clair et sobre : fond gris très pâle, cartes blanches, une seule couleur d'accent (bleu) et
les couleurs de sévérité réservées aux badges. Pas de graphique décoratif : des chiffres et un tableau
lisibles, en français.

- **Tableau de bord** : quatre chiffres clés (vulnérabilités, critiques, priorité P1, risque maximal),
  la **répartition par sévérité** en cinq tuiles (nombre et pourcentage), puis le tableau
  **Vulnérabilités à traiter**, trié par priorité puis par score : priorité, nom, emplacement
  (IP · port), sévérité, score avec une fine barre, et lien **Voir l'analyse**. Recherche instantanée,
  filtre de sévérité et export PDF.
- **Fiche d'une vulnérabilité** : titre, emplacement, sévérité et priorité ; trois chiffres
  (score /10, vraisemblance /5, impact /5) avec les facteurs qui les expliquent ; l'analyse, le
  **plan de remédiation**, les informations techniques, les **références** (NVD, éditeur), le ticket
  de remédiation et, repliée, la description d'origine du scanner et le détail du calcul.
- Autres pages : Vulnérabilités, Tickets (workflow avec SLA), Actifs, Analyse IA, Scans (lancer Nmap
  ou OpenVAS sur la cible), Statistiques, Rapports, Paramètres.

<p align="center">
  <img src="docs/finding-detail.png" alt="Fiche vsftpd 2.3.4 : score, vraisemblance, impact, plan de remédiation" width="90%">
  <br><sub>Fiche « vsftpd 2.3.4 backdoor » du scan réel : P1, vraisemblance 5 × impact 4.</sub>
</p>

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

Renseignez `METASPLOITABLE_IP` (par défaut `192.168.47.129`) et remplacez les valeurs `replace-with-...`.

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
python3 scripts/scan_and_import.py 192.168.47.129 21,22,23,139,445,1524,3306,3632,5432,5900,6667,8180 "Metasploitable2 Scan"
```

Le seul résultat de scan versionné est le rapport de référence `samples/openvas-metasploitable2.xml`.

---

## ✅ Tests

```bash
cd ai-engine/service && python -m pytest -q     # facteurs, matrice, garde-fous, notes, API, scan réel
cd dashboard/backend && npm test                # KPI, matrice 5×5, tickets
cd dashboard/frontend && npx ng build           # compilation Angular
```

## 🔒 Sécurité

- Tous les ports sont liés à `127.0.0.1` : l'outil est prévu pour un laboratoire local.
- Aucun `.env`, token ou mot de passe n'est commité (voir `.gitignore`).
- Le LLM tourne en local (Ollama) : aucune donnée de scan ne part vers une API cloud.
- Ne scannez que des machines dont vous avez l'autorisation.
