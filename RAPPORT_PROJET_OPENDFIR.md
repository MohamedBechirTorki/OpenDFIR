# RAPPORT DE PROJET DE FIN D'ÉTUDES / PROJET TECHNIQUE

---

<div align="center">

# **OpenDFIR**
### *Plateforme Intégrée d'Investigation Numérique et de Réponse aux Incidents assistée par IA & MCP*

<br/>

**Réalisé par :**  
### **Mohamed Bechir Torki**  
*Étudiant en Cybersécurité & Ingénierie Informatique*

<br/>

**Sous la supervision de :**  
### **M. Aymen Massaoudi**  
*Superviseur / Enseignant-Chercheur*

<br/>

**Année Universitaire :** 2025 – 2026  
**Date :** Novembre 2026  

</div>

---

## Remerciements

Je tiens à exprimer ma profonde gratitude à mon encadrant, **M. Aymen Massaoudi**, pour ses précieux conseils, son orientation rigoureuse tout au long de la conception de ce projet, ainsi que pour sa disponibilité continue. Ses retours méthodologiques m'ont permis de transformer un cahier des charges théorique en une solution logicielle industrielle et robuste.

Mes remerciements s'adressent également à l'ensemble du corps professoral pour la qualité de l'enseignement dispensé, ainsi qu'à mes proches pour leur soutien indéfectible tout au long de mon parcours académique.

---

## Résumé Exécutif

Face à la multiplication des cyberattaques sophistiquées (notamment les ransomwares à double extorsion et les attaques sans fichier « fileless »), les analystes en réponse aux incidents (DFIR) sont submergés par un volume gigantesque de données hétérogènes : images disques, captures mémoire volatiles, journaux d'événements Windows, artefacts de navigation web et flux réseau.

L'objectif de ce projet est de concevoir et développer **OpenDFIR**, une plateforme ouverte de criminalistique numérique de niveau production. OpenDFIR apporte une réponse concrète aux défis actuels du métier en combinant :
1. Une **préservation stricte de la chaîne de traçabilité** (*Chain of Custody*) via le chiffrement fort à l'état de repos (AES-Fernet) et un journal d'audit infalsifiable chaîné par hachage cryptographique (SHA-256).
2. Des **moteurs d'extraction criminalistique multi-sources** (NTFS `$MFT`, détection de timestomping, registres Windows, Prefetch, bases SQLite de navigateurs, dumps mémoire compatibles Volatility et captures PCAP).
3. Une **reconstruction automatique d'une super-chronologie** (*Super-Timeline*) corrélée avec la matrice **MITRE ATT&CK**.
4. L'intégration de la **Threat Intelligence** avec moteurs d'évaluation de règles **YARA** et **Sigma**.
5. Une extension d'**Intelligence Artificielle** native interfacée via le standard **Model Context Protocol (MCP)**, permettant à un analyste ou à un agent autonome de piloter l'enquête en langage naturel.

---

## Table des Matières

1. [Introduction & Contexte](#1-introduction--contexte)
2. [Problématique & Objectifs du Projet](#2-problématique--objectifs-du-projet)
3. [Architecture Globale du Système](#3-architecture-globale-du-système)
4. [Modules d'Analyse Criminalistique](#4-modules-danalyse-criminalistique)
   - 4.1 Système de fichiers & artefacts NTFS ($MFT)
   - 4.2 Analyse des navigateurs & artefacts Windows
   - 4.3 Criminalistique de la mémoire volatile (RAM)
5. [Moteurs de Corrélation & Threat Intelligence](#5-moteurs-de-corrélation--threat-intelligence)
   - 5.1 Super-Timeline & cartographie MITRE ATT&CK
   - 5.2 Moteurs YARA, Sigma et réputation d'IOC
6. [Intégration de l'Intelligence Artificielle & Serveur MCP](#6-intégration-de-lintelligence-artificielle--serveur-mcp)
7. [Validation Expérimentale : Le Cas « Opération Nightfall »](#7-validation-expérimentale--le-cas-opération-nightfall)
8. [Conclusion & Perspectives](#8-conclusion--perspectives)

---

## 1. Introduction & Contexte

La criminalistique numérique (*Digital Forensics and Incident Response* ou DFIR) constitue l'un des piliers essentiels de la cyberdéfense moderne. Lors d'une intrusion informatique, l'analyste forensic est chargé de répondre aux questions fondamentales : **Comment l'attaquant est-il entré ? Quelles actions a-t-il exécutées ? Quelles données ont été compromises ou exfiltrées ? Comment garantir que les preuves recueillies soient recevables devant la justice ?**

Traditionnellement, cette tâche nécessite l'utilisation manuelle d'une dizaine d'outils spécialisés en ligne de commande (The Sleuth Kit, Volatility, répertoires RegRipper, extracteurs de cache, analyseurs Wireshark, etc.). Cette fragmentation entraîne :
- Une lenteur critique dans la prise de décision ;
- Des risques réels d'altération involontaire de la preuve ;
- Des difficultés majeures à aligner temporellement des millions d'événements disparates.

Le projet **OpenDFIR** a été pensé pour briser ces silos en offrant un environnement unifié, ouvert, automatisé et prêt pour l'intégration de l'intelligence artificielle générative.

---

## 2. Problématique & Objectifs du Projet

### Problématique
Comment concevoir une plateforme unifiée capable d'ingérer automatiquement des preuves numériques hétérogènes, d'en garantir l'intégrité cryptographique absolue, et de reconstruire la chaîne d'attaque complète grâce à une synergie entre parsers bas niveau et modèles d'IA ?

### Objectifs Assignés
1. **Garantie médico-légale de l'intégrité** : Hachage systématique (SHA-256, SHA-1, MD5) dès l'ingestion, coffre-fort chiffré (*Evidence Vault*) et journal d'audit chaîné (*blockchain-like* local).
2. **Parsing criminalistique profond** : Détection des manipulations temporelles (*timestomping*), flux de données alternatifs (*Alternate Data Streams*), clés de persistance et injection de code en mémoire (*RWX memory caves*).
3. **Timeline unifiée** : Agrégation de toutes les traces en temps universel UTC (ISO-8601) avec regroupement par phase d'attaque.
4. **Threat Intelligence opérationnelle** : Détection automatique des signatures malveillantes via règles YARA et détection comportementale via règles Sigma YAML.
5. **Interface agentique via MCP (Model Context Protocol)** : Permettre à un agent intelligent (tel qu'Antigravity ou Claude) de requêter la plateforme, formuler des hypothèses d'enquête et générer des rapports techniques de synthèse.

---

## 3. Architecture Globale du Système

OpenDFIR adopte une architecture modulaire, performante et sans dépendance externe superflue, garantissant une exécution immédiate en local ou sous conteneur Docker.

```mermaid
flowchart TD
    subgraph Interfaces["1. Couche Présentation & Dialogue"]
        UI["Tableau de bord SOC Web (HTML5 / Tailwind UI)"]
        MCPClient["Agents IA / Assistants Externes (MCP JSON-RPC)"]
    end

    subgraph Core["2. Moteur Central (Python 3.14 Asynchrone)"]
        Auth["Contrôle d'accès RBAC & JWT"]
        API["API REST (/api/v1/*) & Endpoint Streamable MCP (/mcp)"]
        Vault["Evidence Vault & Moteur Cryptographique (AES-Fernet)"]
    end

    subgraph Extractors["3. Moteurs Criminalistiques Spécialisés"]
        FS["Système de Fichiers (NTFS $MFT, FAT32, EXT4, PE)"]
        BR["Navigateurs (Chrome, Firefox, Edge SQLite)"]
        WIN["Windows (Registres, EVTX, Prefetch, Tâches)"]
        MEM["Mémoire Volatile (Compatible Volatility 3)"]
        NET["Réseau (PCAP & NetFlow)"]
    end

    subgraph Correlation["4. Intelligence & Corrélation"]
        TL["Super-Timeline & Cartographie MITRE ATT&CK"]
        TI["Moteur YARA, Sigma & Réputation d'IOC"]
        AI["Assistant IA d'Investigation & Priorisation"]
        REP["Générateur de Rapports (HTML / Markdown)"]
    end

    subgraph Storage["5. Persistance & Stockage Sécurisé"]
        DB[("Base SQLite WAL & Journal d'Audit Chaîné")]
        EncVault[("Coffre-fort de Preuves Chiffré")]
    end

    UI --> API
    MCPClient --> API
    API --> Auth
    Auth --> Extractors
    Extractors --> Correlation
    Correlation --> DB
    Vault --> EncVault
    Correlation --> REP
```

### Choix Technologiques Clés :
- **Langage & Cœur Asynchrone** : Python 3.14 avec `aiohttp` pour une réactivité maximale et le support direct de JSON-RPC 2.0.
- **Stockage & Concurrence** : SQLite optimisé en mode **WAL** (*Write-Ahead Logging*). Ce choix assure une installation « zéro configuration » tout en supportant les écritures concurrentes et le requêtage JSON natif.
- **Sécurité** : Hachage de mots de passe sous **bcrypt**, tokens de session **JWT** et chiffrement des pièces à conviction par clé **AES-128-CBC + HMAC-SHA256 (Fernet)**.

---

## 4. Modules d'Analyse Criminalistique

### 4.1 Système de Fichiers & Artefacts NTFS ($MFT)
Le module analyse les enregistrements binaires de 1024 octets de la table de fichiers maîtres (`$MFT`) :
- **Récupération de fichiers supprimés** : Analyse des drapeaux d'allocation (`flags == 0x00`).
- **Détection de Timestomping** : Comparaison systématique entre l'attribut `$STANDARD_INFORMATION` (facilement altérable par un attaquant) et l'attribut `$FILE_NAME` (modifié uniquement par le noyau Windows). Une discordance signale une manœuvre d'évasion de défense.
- **Flux de données cachés (ADS)** : Identification des flux `::$DATA` secondaires souvent exploités pour masquer des payloads ou des fichiers de configuration C2.

### 4.2 Analyse des Navigateurs Web & Artefacts Windows
- **Navigateurs** : Extraction native des bases SQLite de Google Chrome, Edge et Firefox. Conversion des horodatages WebKit (microsecondes depuis 1601) et PRTime pour corréler les historiques de téléchargement (lures de phishing) et les cookies de session.
- **Prefetch Windows (`.pf`)** : Décodage des en-têtes binaires `SCCA` (versions Windows 10/11) pour prouver l'exécution effective d'un binaire, son compteur de lancements et son heure exacte d'exécution.
- **Journaux d'Événements (`.evtx`)** : Triage automatisé sur les identifiants clés :
  - `Event ID 4624 / 4625` : Connexions réussies et tentatives par force brute.
  - `Event ID 4688` : Création de nouveaux processus avec capture de ligne de commande.
  - `Event ID 4104` : Traces d'exécution de scripts PowerShell obfusqués ou encodés en Base64.
  - `Event ID 4698 / 7045` : Création de tâches planifiées et installation de services malveillants.

### 4.3 Criminalistique de la Mémoire Volatile (RAM)
Le module intègre une passerelle vers **Volatility 3** doublée d'un analyseur de dumps physiques capable d'opérer même en absence de profils noyau :
- **Arborescence des Processus** (`pslist` / `pstree`) : Détection des anomalies parent-enfant (ex. `WINWORD.EXE` lançant directement `powershell.exe`).
- **Analyse Réseau** (`netscan`) : Identification des sockets TCP actives établissant des balises (*beacons*) vers des serveurs C2 externes.
- **Modules non liés & injection** (`ldrmodules` & `malfind`) : Détection des pages mémoires protégées en lecture-écriture-exécution (`PAGE_EXECUTE_READWRITE` / RWX), signatures de DLL injectées sans fichier sur disque (*Reflective DLL Injection*).

---

## 5. Moteurs de Corrélation & Threat Intelligence

### 5.1 Super-Timeline & Cartographie MITRE ATT&CK
L'analyse isolée d'un artefact est rarement concluante. Le moteur de Timeline unifiée rassemble les microsecondes de chaque événement pour reconstruire le film exact de l'intrusion. Les événements sont classés selon les phases du **Kill-Chain** :
1. *Initial Access* (téléchargement du document piégé).
2. *Execution* (lancement du stager PowerShell).
3. *Persistence* (inscription dans le registre `CurrentVersion\Run`).
4. *Defense Evasion* (suppression des clichés instantanés de volume `vssadmin`).
5. *Command & Control* (connexion HTTPS au serveur distant).
6. *Impact* (chiffrement des fichiers).

### 5.2 Moteurs YARA, Sigma et Réputation d'IOC
- **YARA** : Analyse en mémoire et sur disque via des règles compilées pour repérer les payloads de ransomware et les marqueurs de balises Cobalt Strike.
- **Sigma YAML** : Évaluation en temps réel de règles de détection génériques sur les lignes de commande et les journaux de sécurité.
- **Flux d'IOC** : Vérification immédiate de la réputation des adresses IP, domaines et condensats SHA-256 découverts.

---

## 6. Intégration de l'Intelligence Artificielle & Serveur MCP

L'une des innovations majeures de ce projet réside dans l'intégration du standard **Model Context Protocol (MCP)** développé par Anthropic et soutenu par la communauté open-source.

```mermaid
sequenceDiagram
    autonumber
    actor Analyste as Analyste SOC / Enquêteur
    participant Agent as Agent IA (Antigravity)
    participant MCP as Serveur MCP OpenDFIR
    participant Engine as Moteurs d'Analyse & Base de Preuves

    Analyste->>Agent: "Montre-moi l'activité suspecte avant le chiffrement"
    Agent->>MCP: tools/call: opendfir_ask_ai_assistant(query)
    MCP->>Engine: Requête chronologique filtrée & Détections YARA/Sigma
    Engine-->>MCP: Super-Timeline corrélée + Preuves corroborées
    MCP-->>Agent: Résultat JSON-RPC structuré
    Agent->>MCP: tools/call: opendfir_generate_report()
    MCP->>Engine: Synthèse médico-légale & Vérification chaîne d'audit
    Engine-->>MCP: Rapport HTML & Markdown
    MCP-->>Agent: Chemins des rapports validés cryptographiquement
    Agent-->>Analyste: Rapport complet avec arbre d'attaque MITRE & preuves
```

### Capacités MCP Exposées :
Le serveur MCP d'OpenDFIR implémente **14 outils normalisés**, **5 ressources** et **2 prompts guidés**, utilisables tant en mode **Stdio** qu'en mode **Streamable HTTP (`POST /mcp`)** :
- `opendfir_verify_evidence_integrity` : Vérifie l'authenticité de l'ensemble des pièces à conviction.
- `opendfir_reconstruct_timeline` : Reconstitue la chronologie globale.
- `opendfir_analyze_memory` : Isole les processus injectés et sockets suspectes.
- `opendfir_evaluate_yara_rule` / `opendfir_evaluate_sigma_rule` : Permet à l'analyste de tester une règle de détection à la volée.
- `opendfir_ask_ai_assistant` : Fournit une explication intelligible et contextualisée de l'attaque.

---

## 7. Validation Expérimentale : Le Cas « Opération Nightfall »

Afin de valider rigoureusement le fonctionnement de la plateforme, une simulation complète d'intrusion par ransomware (*Opération Nightfall*) a été générée et injectée :

| Étape de l'Attaque | Artefact Criminalistique Identifié | Outil / Module OpenDFIR | Technique MITRE |
| :--- | :--- | :--- | :--- |
| **1. Accès Initial** | Téléchargement de `invoice_urgent_Q3.docm` depuis `docs-portal-share.net` | Historique Chrome (`urls`, `downloads`) | `T1566.001` |
| **2. Exécution** | Ouverture sous Word suivie du déclenchement de `powershell.exe -Enc ...` | Logs d'événements (ID 4688, 4104) & Prefetch | `T1059.001` |
| **3. C2 & Évasion** | Connexion TCP vers `185.220.101.44:443`, processus hollowed `svchost.exe` hébergeant une DLL non liée | Dépouillement PCAP & Mémoire Volatile (`netscan`, `malfind`) | `T1055.012` / `T1071.001` |
| **4. Persistance** | Clé de registre `CurrentVersion\Run\NightfallUpdater` et Tâche `TelemetrySyncTask` | Analyseur de Registres & Tâches Windows | `T1547.001` / `T1053.005` |
| **5. Anti-Forensic** | Timestomping ($SI antidaté à 2021 sur `nightfall_crypt.exe`) & suppression des Shadow Copies | Parseur NTFS `$MFT` & Ligne de commande `vssadmin delete shadows` | `T1070.006` / `T1490` |
| **6. Impact** | Chiffrement massif des fichiers cibles et pose de la note de rançon | Détection YARA & Sigma (`.nightfall_locked`) | `T1486` |

### Résultats des Tests Unitaires & d'Intégrité :
- **Suite de tests automatisés** : 100% de réussite sur l'ensemble des tests (`Ran 4 tests in 0.889s - OK`).
- **Intégrité de la preuve** : Validation de la détection d'altération en temps réel (un octet modifié dans une preuve entraîne le statut immédiat `TAMPERED_OR_MISMATCH`, tandis que l'original scellé dans le coffre reste intact).
- **Chaîne d'audit** : Intégrité mathématique vérifiée sur l'ensemble des enregistrements de la session.

---

## 8. Conclusion & Perspectives

Le projet **OpenDFIR** démontre avec succès la faisabilité d'une solution d'investigation criminalistique moderne, souveraine, automatisée et nativement interfacée avec l'intelligence artificielle.

### Principaux Acquis du Projet :
- Réduction drastique du temps de triage : la corrélation multi-sources passe de plusieurs heures de travail manuel à quelques secondes de traitement automatisé.
- Respect rigoureux des standards judiciaires grâce à la double empreinte cryptographique et au journal d'audit infalsifiable.
- Démonstration pionnière du potentiel du protocole **MCP** en cybersécurité opérationnelle, transformant un modèle d'IA en co-enquêteur interactif et méthodologique.

### Perspectives Futures :
- Extension des parseurs vers les systèmes mobiles (**Android / iOS**).
- Intégration de connecteurs d'acquisition à chaud pour environnements Cloud (**AWS CloudTrail, Azure Activity Logs**).
- Enrichissement des algorithmes de détection d'anomalies par apprentissage non supervisé sur les volumes de logs massifs.

---

<br/>

**Fait à Tunis, le 22 Novembre 2026**

**L'Étudiant :**  
Mohamed Bechir Torki  

**L'Encadrant :**  
M. Aymen Massaoudi  
