# swarm-redteam-fuzzer

**Fuzzing adversarial du moteur `isp-ai-swarm-defense` : mesure de la robustesse du detecteur face a des attaques structurelles (jitter, decalage, reordonnancement).**

Le fuzzer ne modifie pas le moteur : il genere des variantes de trafic et
mesure ce que le detecteur en dit. Objectif : trouver les transformations qui
font chuter le taux de detection (T3) sans toucher aux signaux simples.

## Mutations

| Mutation | Ce qu'elle simule |
|---|---|
| `identity` | reference, aucune transformation |
| `jitter_sigma_0.25` / `jitter_sigma_1.0` | bruit de timing croissant sur les timestamps |
| `stagger_30s` | decalage de 30 s entre les sessions d'un swarm |
| `shuffle_order` | reordonnancement aleatoire des requetes **dans** chaque session |
| `shuffle_shared_order` | reordonnancement **partage** par toutes les sessions d'un swarm |

## Resultats (seed 20261203, 20 000 sessions)

| Mutation | AI_DISGUISED T3 | AI_HARDENED_SWARM T3 | AI_HARDENED_SCATTER T3 | Humain T3 | Humain T1+ |
|---|---|---|---|---|---|
| identity | 1.000 | 0.982 | 0.000 | 0.000 | 0.010 |
| jitter_sigma_0.25 | 1.000 | 0.979 | 0.000 | 0.000 | 0.010 |
| jitter_sigma_1.0 | 1.000 | 0.794 | 0.000 | 0.000 | 0.010 |
| stagger_30s | 1.000 | 0.982 | 0.000 | 0.000 | 0.010 |
| shuffle_order | 1.000 | **0.048** | 0.000 | 0.000 | 0.010 |
| shuffle_shared_order | 1.000 | **0.495** | 0.000 | 0.000 | 0.010 |

Lecture :

1. Le jitter faible et le decalage de 30 s ne font presque rien (98 % de
   detection) : le detecteur n'est pas fragile au timing.
2. Le jitter fort (`sigma=1.0`) fait chuter la detection a 79 %.
3. **Le reordonnancement interne d'une session est la faille principale** :
   98,2 % -> 4,8 %. Les familles temporelles (inter-arrivals, rythme) perdent
   toute information utile quand l'ordre des requetes est permute.
4. Meme en partageant le meme ordre dans tout le swarm (`shuffle_shared_order`),
   la detection reste a 49,5 % : l'identite de *pattern* entre agents n'est
   pas exploitee par le moteur actuel.
5. `AI_HARDENED_SCATTER` reste a 0 % dans toutes les variantes : la famille
   "scatter" (agents independants, aucun pattern commun) n'est pas detectable
   par ce moteur, c'est attendu et documente.

## Famille C3 (correlation de rang)

Le fuzzer mesure aussi la famille C3 (correlation de Spearman entre agents
d'un meme cohort) sur les memes variantes, avec un seuil calibre sur le split
humain de validation (99,5e percentile, FPR humain 0,59 %).

Resultats : C3 ne detecte que 17 % des `AI_DISGUISED` (sequences de tailles de
reponse correlees) et **0 %** des swarms (`AI_HARDENED_SWARM`) et des scatters,
sur toutes les mutations.

Interpretation honnete : dans ce simulateur, les agents d'un swarm telechargent
des tailles de reponse et des motifs de pages *independants* ; il n'existe donc
aucune structure de rang commune a mesurer. C3 est correctlye pour un
crawler qui suit le meme parcours (memes pages, memes tailles), mais elle est
inoperante contre ce modele d'attaque. Valider C3 contre un vrai "swarm a
parcours partage" exige un nouveau generateur (`shared_template_crawler`),
non fourni ici.

## Usage

```powershell
$env:PYTHONPATH = "D:\Code\swarm-redteam-fuzzer"
python swarm_redteam\fuzzer.py --sessions 20000 --out results

python -m pytest tests -q
```

Le moteur est charge depuis `isp-ai-swarm-defense` (variable d'environnement
`PYTHONPATH` ou installation locale). Sorties : `results/redteam_results.json`
et `results/redteam_results.md`.

## Limites

- Les resultats dependent entierement du generateur de trafic du simulateur ;
  ils ne mesurent pas la detection sur du trafic reel.
- Le seuil C3 est calibre sur 20 000 sessions simulees ; il doit etre
  recalibre sur une capture reelle avant tout usage en production.
- Aucune famille de detection n'est modifiee par ce depot.

## Licence

MIT — voir `LICENSE`.
