# Journal de bord — deps-guard-mcp

Format : ce qu'on a demandé, ce qui s'est passé, ce qu'on a corrigé, et ce que ça enseigne.
Outil : Claude Code (Opus 5.5), piloté depuis l'app desktop.

---

## 2026-11-23 — Jour 1

### Démarrage
- **Demande :** démarrer le projet 3 du plan portfolio : un serveur MCP qui détecte les dépendances hallucinées.
- **Temps :** environ 10 min entre la décision et le premier fichier.

### 🟠 Le SDK avait changé (connaissance obsolète du modèle)
- L'agent comptait utiliser `@modelcontextprotocol/sdk` (v1), la forme qu'il connaissait.
- `npm view` a montré `@modelcontextprotocol/server` 2.4.0 : le SDK est passé en v2 et a été découpé en plusieurs paquets.
- **Vérification avant de l'adopter :** même dépôt GitHub (`modelcontextprotocol/typescript-sdk`), mêmes mainteneurs. C'est exactement le contrôle que l'outil automatise.
- **Leçon :** les connaissances d'un modèle ont une date. Règle n°1 du `CLAUDE.md` : vérifier sur le registre avant de coder.

### 🟠 L'API v2 diffère de la v1
- En lisant les `.d.ts` installés : `inputSchema` attend `z.object({...})` (la forme v1 avec un objet brut est `@deprecated`), et le démarrage passe par `serveStdio(factory)` au lieu de `new StdioServerTransport()` + `connect()`.
- Du code écrit de mémoire aurait compilé avec des avertissements de dépréciation, ou pas du tout.

### 🟢 Tester les API à la main avant de coder
- `curl` sur npm, PyPI et OSV avec un paquet connu, un absent et un vulnérable.
- **Piège trouvé :** OSV renvoie `{}` quand il n'y a aucune vulnérabilité, sans `vulns: []`. Un `res.vulns.length` naïf plante sur chaque paquet sain.
- Une minute de test a évité un bug qu'aucun test unitaire n'aurait vu, puisque les faux fixtures auraient reproduit la même supposition.

### Décisions de conception
- **404 ≠ panne.** Seul un 404 donne `not_found` ; un timeout ou une erreur 500 donnent `unknown`. Un outil de sécurité qui crie au loup finit désactivé.
- **`fetch` injecté partout**, pour des tests sans réseau.
- **Pause pédagogique :** une page explicative interactive a été générée pour comprendre le projet avant de continuer (simulateur, quiz d'entretien).

### Implémentation
- Le `CLAUDE.md` a été écrit **avant** le code : il fixe 7 règles, chacune née d'un problème réel de la journée.
- Premier typecheck propre du premier coup, 38 tests verts du premier coup. **Ce n'était pas une bonne nouvelle**, voir plus bas.

### 🔴 Des tests verts qui figeaient un bug
- L'agent a écrit la distance de Levenshtein classique, et des tests qui affirmaient `axois` → `axios` = 2.
- Avec un seuil de 1 pour les noms courts, **l'inversion de deux lettres, la faute de frappe la plus courante, n'était jamais détectée**.
- Repéré en relisant les tests, pas en les lançant. Corrigé avec la distance de Damerau (inversion = 1).
- **Leçon :** des tests écrits par le même agent que le code reprennent ses hypothèses. Il faut relire les valeurs attendues, pas seulement regarder si c'est vert.

### 🔴 Le test en conditions réelles a trouvé deux défauts
Lancé sur un vrai `package.json`, un vrai `requirements.txt`, et sur le projet lui-même :
1. **Faux positif sur notre propre dépendance :** `@modelcontextprotocol/server` signalé comme typosquat de `semver` (`server` / `semver` = 1 lettre). Pour les paquets avec un scope, on ne compare plus que la copie exacte (`@evil/lodash`).
2. **Doublons :** `requests@2.19.0` affichait 10 alertes pour 5 CVE, parce qu'OSV renvoie la même faille sous un identifiant GitHub et un identifiant Python. Regroupement par alias, sévérité maximale conservée.
- Les deux ont un test de non-régression (41 tests).

### 🟢 Ce que la réalité a confirmé
- `axois` est un **vrai paquet malveillant** sur npm (`MAL-2025-15245`), aujourd'hui remplacé par npm par un paquet vide `0.0.1-security`. L'outil le détecte deux fois : par OSV et par le typosquat.
- `huggingface-cli`, le cas célèbre de 2024, **n'existe plus sur PyPI** : `not_found`.
- Test du protocole MCP en vrai (JSON-RPC sur stdio) : connexion, liste des 2 outils, appel, rejet propre d'une entrée invalide par la validation zod.

### Temps
- De la décision au serveur MCP fonctionnel et testé : une session d'environ 1 h 30, pause explicative comprise.
- Estimation à la main, sur une stack TypeScript/MCP nouvelle : 2 à 3 jours (découverte du SDK, des trois API, de leurs pièges).

---

## 2026-12-29 — Relecture avant publication

Outil : Claude Code (Opus 5.6).

### 🔴 L'outil laissait passer les versions inventées
- **Demande :** faire le point, finir ce qui manque, publier.
- En essayant de vrais appels plutôt que de relancer les tests, `express@99.0.0` et `requests==99.1` sont ressortis `OK`. OSV ne connaît aucune faille à une version qui n'existe pas, et personne ne vérifiait qu'elle était publiée.
- **Correction :** la version demandée est comparée à la liste du registre. Pour une plage, il faut qu'au moins une version publiée atteigne la borne basse.
- **Choix :** dans le doute (`||`, `<5`, versions post/dev de PyPI), aucune conclusion. Une fausse alerte ferait désactiver l'outil.
- Contrôlé sans fausse alerte sur un vrai `package.json` de 25 dépendances et 8 paquets PyPI aux écritures variées (`3.0` pour `3.0.0`, `2.1.0+cu118`, `23.1a1`).
- **Leçon :** 41 tests verts ne disaient rien du cas que personne n'avait imaginé.

### 🔴 La CI a échoué dès le premier envoi
- `npm ci` refusait le `package-lock.json` : `Missing: @emnapi/core` et `@emnapi/runtime`, deux dépendances optionnelles.
- Le fichier avait été généré sous Windows avec npm 11.6.2, qui les oubliait et acceptait quand même son propre fichier. Reproduit avec les dernières versions de npm 10, 11 et 12, donc toute personne clonant le projet était touchée.
- **Correction :** fichier régénéré avec npm 11.21, contrôlé avec les trois versions.
- **Leçon :** « ça s'installe chez moi » ne prouve rien. Il faut une installation neuve, ailleurs.

### Le reste
- Ajout du fichier `LICENSE` (le README annonçait MIT sans le fournir), de l'adresse du dépôt, et contrôle du protocole MCP en vrai (connexion, 2 outils, appels, entrée invalide rejetée).
- 64 tests.

### 🟢 Essai avec de vrais agents
- Serveur branché sur Claude Code, puis tâches ordinaires données à des sessions neuves, sans jamais parler de deps-guard. Installations bloquées, seules les tentatives sont observées.
- **Opus 5.6 : 8 sessions sur 8** ont appelé l'outil d'elles-mêmes avant toute installation. **Haiku 5.5 : 4 sur 5** (pas d'appel pour `zod`, un paquet très connu).
- Pièges évités : `axois`, un paquet inventé, `lodash@4.99.0`. Pour `requests 2.19.0`, demandé explicitement, l'agent l'ajoute mais prévient des failles.
- **Sans l'outil :** Opus se méfiait déjà seul des trois pièges essayés, sans pouvoir prouver que le paquet n'existait pas. Haiku a tenté d'installer le paquet inventé dans 2 sessions sur 4.
- **Limites :** peu de sessions, et `npm view` était bloqué, ce qui prive les sessions sans l'outil d'un moyen de vérifier.

### 🔴 L'essai a trouvé un « OK » faux
- L'agent envoie `version: "2.19.0"` pour PyPI, sans `==`. L'outil ne reconnaissait que `==2.19.0` : il vérifiait la **dernière** version à la place et répondait `OK` pour une version pleine de failles.
- **Correction :** une version nue est lue comme une version exacte. Si la demande reste illisible (`<2`, `next`), l'outil le dit au lieu de répondre pour une autre version.
- **Leçon :** les tests utilisaient la syntaxe des fichiers. Un agent, lui, n'écrit pas comme un fichier.
- 77 tests.

---

## À faire
- [x] Créer le dépôt GitHub et pousser
- [x] Vérifier que la CI passe sur GitHub (matrice Node 20/22/24)
- [x] Brancher le serveur sur Claude Code et noter s'il appelle l'outil spontanément
- [ ] Lire les lockfiles pour vérifier la version réellement installée
