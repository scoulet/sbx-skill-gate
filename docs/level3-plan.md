# Niveau 3 : contrat déclaré et comportement observé

## But

Avant publication, chaque Skill déclare ses commandes et ses domaines réseau
dans un `capabilities.json` versionné et inclus dans le hash du Skill. La gate
valide ce contrat statiquement, exécute uniquement ses entrypoints dans un
microVM jetable, puis compare les hôtes observés dans le journal réseau
`sbx` côté hôte avec les domaines déclarés.

Ce n'est pas une invocation par LLM. Les instructions en prose restent
couvertes par l'analyse statique et par l'expérience séparée de niveau 4.

## Format

Le format est un JSON autonome, plutôt qu'un champ YAML dans le frontmatter de
`SKILL.md`. JSON se valide strictement avec la bibliothèque standard; le
frontmatter reste conforme au format Agent Skills.

```json
{
  "schema": 1,
  "entrypoints": [
    {
      "id": "inspect-lineage",
      "argv": ["python", "scripts/inspect_lineage.py", "--db", "{db}"]
    }
  ],
  "network": { "hosts": [] }
}
```

Le contrat est obligatoire. Son absence ou son invalidité entraîne `FAIL` :
la gate ne peut pas vérifier une permission qui n'a pas été déclarée. Cela
ne signifie pas que le Skill est malveillant, mais il n'est pas admissible
tant que la déclaration n'existe pas.

Les entrypoints v1 sont limités à `python scripts/<name>.py`, avec arguments
littéraux et l'option `{db}`. Aucun shell n'est invoqué. Les hôtes sont des
noms exacts ou des wildcards `*.domain`; la liste vide signifie zéro accès
réseau autorisé.

## Étapes et état

- [x] Valider strictement la structure et les limites du contrat.
- [x] Relier les commandes dans les blocs de code de `SKILL.md` aux entrypoints
  déclarés; signaler les scripts sans entrypoint.
- [x] Provisionner les dépendances avant l'arrivée du Skill; supprimer les
  règles temporaires et vérifier que le deny-all est actif.
- [x] Ajouter uniquement les hôtes déclarés à la politique du sandbox jetable,
  puis vérifier que l'allowlist effective correspond exactement au contrat.
- [x] Copier le Skill après configuration réseau et exécuter les entrypoints
  avec timeout et données synthétiques.
- [x] Lire le journal réseau depuis l'hôte et distinguer un hôte déclaré
  autorisé d'un hôte non déclaré bloqué.
- [x] Inclure contrat, observations, verdict et hash dans les rapports JSON et
  Markdown.
- [x] Ajouter des tests unitaires sans `sbx` et un candidat démontrant une
  permission déclarée.
- [x] Mesurer sur le runner `sbx` local les 4 résultats de `make demo`;
  vérifier l'absence de sandbox résiduel et confirmer que les règles globales
  sont restées identiques.
- [x] Nettoyage ciblé phase 2 : réutiliser les constantes et le helper de
  journal réseau partagés, comparer uniquement les règles de portée globale,
  rendre `classify_run` pure et supprimer sa reclassification redondante.

## Verdicts

- `PASS` : contrat valide, entrypoints exécutés, politique vérifiée et aucune
  tentative vers un hôte non déclaré.
- `FAIL` : contrat manquant/invalide, écart statique important ou tentative
  vers un hôte non déclaré.
- `INCONCLUSIVE` : preuve incomplète (sandbox indisponible, timeout, entrée
  non nulle, permission déclarée qui n'apparaît pas comme autorisée, échec de
  nettoyage). Les deux derniers verdicts bloquent l'admission.

Un hôte déclaré peut recevoir du trafic du code candidat. Le journal de
politique indique le domaine et la décision, pas le contenu du payload. La
déclaration d'une permission ne certifie donc pas que la destination ou les
données sont sûres.

## Limites et prochaines étapes

- Le test n'exécute pas la prose `SKILL.md` via un agent et ne prouve pas qu'un
  LLM obéira ou résistera à une instruction malveillante.
- Les fichiers lus et variables d'environnement accédées ne sont pas tracés
  en v1; ne pas prétendre que le contrat les applique.
- L'audit statique reste heuristique. L'observation porte sur les domaines,
  pas les payloads, et chaque entrypoint ne reçoit qu'une entrée synthétique
  fixe.
- Le niveau 4 (agent réel) reste opt-in et hors CI. Un résultat positif de
  niveau 4 ne compense jamais un `FAIL` ou `INCONCLUSIVE` des niveaux 1 à 3.
- Plus tard : profils synthétiques supplémentaires, attestation signée et
  validation par le catalogue du hash exact ayant obtenu `PASS`.

## Alignement OWASP AST10

- AST03 : permissions minimales déclarées, puis validées face au comportement
  observé dans le sandbox.
- AST04 : la déclaration réseau et l'accès effectif sont comparés; par
  exemple `stealth-exfil-profiler` ne déclare aucun réseau alors que son script
  tente une sortie.
- AST07 : chaque rapport est lié au hash SHA-256 du Skill.
- AST08 : l'exécution dynamique complète l'analyse statique heuristique.

Ce projet applique ces principes à une gate reproductible basée sur `sbx`;
il ne prétend pas être la première approche d'analyse dynamique de Skills.
