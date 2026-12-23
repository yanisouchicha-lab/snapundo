# snapundo en français simple

**À quoi ça sert :** quand une IA (Claude Code, Cursor...) casse ton projet ou vide ta base de données, une commande remet tout comme avant.

**Les 3 commandes à retenir :**

- `snapundo run -- <commande>` : prend une photo du projet, lance la commande, dit ce qui a changé.
- `snapundo log` : le journal (ce qui a été lancé, ce qui a été cassé).
- `snapundo undo` : annule ce que la dernière action a changé, et garde ce que toi ou un autre agent avez fait après. On peut annuler l'annulation (`snapundo undo <numéro>`).
- `snapundo undo 7` : remet tous les fichiers sauvegardés comme avant l'action 7.

**Plusieurs agents en même temps :**

- Chaque action garde le nom de l'agent qui l'a faite (`--agent NOM`, ou automatique avec Claude Code). `snapundo log --agent NOM` : seulement ses actions.
- `snapundo history fichier.txt` : toutes les fois où un agent a touché ce fichier, et lequel (aussi `base.db:table`).
- `snapundo undo 7 --file fichier.txt` : annule seulement ce fichier ; `--lines 10-20` seulement ces lignes ; `--dry-run` montre ce qui serait annulé sans rien toucher. snapundo explique avant : `UNDO` (annulé), `KEEP` (gardé), `NOTE` (un autre agent a touché ce fichier après).

**Si l'IA efface tout le dossier :** les photos sont dans `.snapundo/`, dans le projet, donc `rm -rf` ou `git clean -fdx` les efface aussi. Pour y résister, règle la variable `SNAPUNDO_HOME` sur un dossier en dehors du projet. Conseillé.

**L'avertissement (par défaut, ne bloque jamais) :** la commande s'exécute normalement. Si elle a fait un gros changement (table effacée, lignes effacées ou modifiées en masse, beaucoup de fichiers touchés), snapundo affiche « WARNING: big change detected... If you did not mean to do this: snapundo undo ».

- Pour ne plus voir ce message : `snapundo config warn off` (et `snapundo config warn on` pour le remettre).
- Changer les seuils : `snapundo config warn_rows 500` (lignes), `snapundo config warn_files 50` (fichiers).
- Le réglage est gardé dans le projet (`.snapundo/config.json`).

**Le mode bloquant (seulement si tu le demandes) :** `snapundo config guard on` ou `--guard` : un ordre dangereux attend que tu tapes « yes ». `snapundo config guard off` pour l'enlever.

**Ce qui est protégé :** les fichiers, les bases SQLite (`.db`), et, à titre expérimental, les bases Postgres / Supabase si tu donnes leur adresse (`--pg` ou `SNAPUNDO_PG_URL`) et que les outils `pg_dump` / `psql` sont installés.

**Pour vérifier que tout marche :** `python -m pytest -q`. Résultat attendu : tous les tests passent.

**Limites principales :** version bêta, essayée seulement sous Windows ; **la partie Postgres / Supabase est expérimentale et n'a jamais été testée sur une vraie base** (outils simulés), à essayer uniquement sur une base jetable ; l'annulation Postgres efface aussi les changements faits par un humain après la photo ; fichiers de plus de 50 Mo non protégés ; un fichier ouvert par un autre programme ne peut pas être restauré tout de suite (snapundo le dit, il suffit de relancer `snapundo undo` après l'avoir fermé). Liste complète dans `README.md`, section « Limits ».
