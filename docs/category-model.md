# Category model and relevance score (Stage 3)

A small text classifier adds **vulnerability-kind categories** (remote code execution, injection,
memory corruption, …) that the rules miss. The rules still run first (CWE numbers and words in
`tagging/data/categories.json`); the model only **adds** tags, and only to vulnerabilities. Themes
such as Ransomware or Phishing stay rule-only.

| | |
| --- | --- |
| File | `threatlens/tagging/data/category-model.json` (1.2 MB, 20,000 words and word pairs, 9 categories) |
| Scoring | `threatlens/tagging/catmodel.py`, pure Python, about 0.03 ms per item; no extra packages in the hourly run |
| Safety | JSON only (never pickle), every value checked, size and term limits; a missing or broken file turns the model off and the rules alone tag |
| Where it runs | `tagging.apply()`, so only items that are new or changed in a run are tagged |

## Gate G3 (2026-11-25)

Design decisions: vulnerabilities first; small classic model; the **severity estimate was dropped**
(it found 7 of 10 critical CVEs but was exact only 56 % of the time, target 65 %); the category
target became "beats the live site", with 0.85 kept as a goal for when human labels exist.

On 200 held-back CVEs from the newest 20 % (never used for training or tuning), labelled by
Claude (AI) from the title and description only, **not human-checked**:

| | precision | recall | F1 | all tags right |
| --- | --- | --- | --- | --- |
| Live site before (rules with CWE) | 0.84 | 0.67 | 0.747 | 54 % |
| Rules + model | 0.77 | 0.79 | **0.778** | 58 % |

The model finds more of the right tags at the cost of some wrong extra ones. On the validation
period (labels from the rules themselves) its per-category F1 is 0.91–0.99.

## Retraining

On the owner's computer, from a local restored backup (training never reads from Neon):

1. Restore the newest full backup into a local database (docs/backup.md).
2. `python -m venv ~/tl-train && ~/tl-train/bin/pip install scikit-learn "psycopg[binary]"`
3. `~/tl-train/bin/python scripts/train_category_model.py --dsn postgresql://…/<local database>`

The script refuses to write the file unless the pure-Python scorer matches scikit-learn (largest
probability gap ≤ 0.01, same tags on ≥ 99 % of validation items). Commit hashes and similar hex ids
are removed from the text first. Run the tests and open a pull request with the printed numbers.

## Tagging old items

Old items get model tags only when a source changes them. A full re-tag (maintenance `retag`)
reads every item once from Neon; run it only when the monthly data-out budget has room
(not while it is above 80 %, as on 2026-11-25).

## Relevance score (Stage 3, step 3.3)

"Sort: Most relevant" and the "Relevance" line in an item's details use one number from 0 to 100,
worked out **in the browser** from fields already in `index.json` (`threatlens/web/filters.js`,
`relevance()`), so it never goes stale, needs no data change and can use this browser's watchlist.

| Part | Points | How |
| --- | --- | --- |
| Severity | 35 | score ÷ 10 × 35; without a score: critical 32, high 24, medium 14, unrated 10, low 5 |
| Exploited | 25 | known exploited (CISA KEV and other sources) |
| Exploit chance | 15 | 15 × √EPSS, so 1 % already gives 1.5 and 25 % gives 7.5 |
| Recent | 15 | 15 × e^(−days/30), from the later of published and added to CISA KEV |
| Sources | 5 | 2.5 for each source beyond the first |
| Watchlist | 5 | matches a watchlist term in this browser |

The details line shows each part that counts, for example
`86 / 100 · severity 31, exploited 25, exploit chance 13, recent 12, sources 5`.
Untrusted values can only lower the score; it always stays a whole number from 0 to 100.

## Owner tag corrections (Stage 3, step 3.5)

Wrong or missing category on an item? Fix it in the admin page (`/admin`, card **Tag corrections**):

1. Enter the item id or just the CVE number, set each category to keep, add or remove, and give a
   reason. Saved in the Worker's KV only, and logged in the action log: **the site does not change yet**.
2. **Download corrections file** gives `tag-corrections.json`. Send it to Claude (or commit it) as
   `threatlens/tagging/data/tag-corrections.json` in a pull request; CI checks every entry (known
   categories only, an id like `cve:CVE-2026-1234`, at most 5,000).
3. After the merge, run the maintenance task **retag-corrections**: it re-tags only the corrected
   items (a few rows, tiny Neon data out). From then on every write keeps the correction.

Corrections win over rules and model: "add" tags are always set and "remove" tags are taken off;
this is the only way a tag is ever removed. The next model training uses them as labels too.
