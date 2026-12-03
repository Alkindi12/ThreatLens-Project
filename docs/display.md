# Display: colours, readability, settings

## Colours

Hues come from the approved mock-up (`docs/mockup.html`). On 2026-11-22 the shades were
adjusted, without changing the look, so that:

- every **text** colour reaches WCAG AA, **4.5 : 1**, on every background (page, card, panel)
  in both light and dark themes;
- white text on coloured badges and buttons reaches 4.5 : 1;
- graphic fills (status dots, graph bars) reach 3 : 1.

`tests/test_site.py::test_colour_tokens_meet_contrast` measures this from `style.css` on every
change, so a new colour that is hard to read fails CI.

| Token | Light | Dark | Used for |
| --- | --- | --- | --- |
| `--text` / `--text-2` / `--text-3` | #0b0b0b / #52514e / #6d6c67 | #f0efec / #c3c2b7 / #8f8e86 | main, secondary, hint text |
| `--accent` | #266cc1 | #3f8be6 | links, selection |
| `--accent-fill` | #266cc1 | #3277ca | buttons and badges with white text |
| `--ok` `--warn` `--bad` | #0c9e0c #bd7a00 #d03b3b | #3fbf3f #f0a92c #ef5a5a | dots, bars, graph fills |
| `--ok-text` `--warn-text` `--bad-text` | #0a7e0a #956000 #c43737 | same as the fills | status words |
| `--crit-text` | #c43737 | #da6666 | the "Exploited" word |

Status is never shown by colour alone: every level also has a word (OK, Look, Problem) or a
label.

## Comic theme

A modern comic-book newspaper (house style, 2026-11-22), in `theme-comic.css`:
yellow masthead and footer strip with a heavy ink rule, halftone paper, white panels with a
3 px ink frame and a hard offset shadow, severity as stickers, "Exploited" as a tilted red
stamp, poster-style uppercase headlines and labels, coloured status tiles, ink-outlined
graph bars (status colours keep their meaning).

Readability rules: the comic look is on frames, labels and headlines; item text and details
stay in a plain font. Its colours are in the same contrast test. No outside fonts (the page
loads nothing from outside): a poster face if the device has one (Impact, Bangers), otherwise
a heavy condensed font that ships with it (Roboto Condensed on Android, Liberation Sans Narrow
or DejaVu Sans Condensed on Linux), always bold. The hover lift is off when the device asks
for reduced motion.

## Display menu

The **Display** button (top right on every page) offers:

| Setting | Choices |
| --- | --- |
| Theme | Automatic (follows the device), Light, Dark, Comic |
| Text size | Normal, Large (115 %), Extra large (130 %); graphs scale too |
| Contrast | Normal, High (secondary and hint text as strong as main text, firmer borders) |

The choice is kept in that browser only (`localStorage`), applied before the page is drawn,
and the page works the same when storage is blocked. **Reset to default** returns to
Automatic / Normal / Normal. More options (for example an accent colour or a compact list) can
be added in `threatlens/web/prefs.js` and `style.css`.


## Phone and theme pass (Stage 2 step 7, 2026-11-23)

`scripts/page_audit.py` opens the feed (list, filters and watchlist open, detail) and the
status page in every theme (light, dark, comic), both contrast settings, at 390 px (phone)
with normal and extra-large text and at 1280 px: 60 combinations. It reports sideways
scrolling, tap targets under 24 x 24 px and text below 4.5:1 (3:1 for large text).

Result after the fixes in this step: no sideways scrolling, no small targets, no low-contrast
text. The one remaining note is intended: on the status page with extra-large text, the
sources table scrolls inside its own box.

Fixed: the status graphs and tiles had fixed minimum widths (300 / 140 px) that pushed the
page sideways with extra-large text; filter drop-downs kept their longest option's width; the
watchlist panel overflowed by a pixel; the comic logo (white on red) was 4.2:1, now 5.9:1.

## Reading order and card wording (1.1)

The feed opens in **Briefing** order: short groups of what to read first, then everything else.

| Group | What is in it | Order inside |
| --- | --- | --- |
| Newly exploited, last 7 days | added to CISA KEV in the last 7 days, at any age of the flaw | newest KEV date first |
| News and breaches, last 14 days | news and breach items (few, and unscored, so other orders bury them) | newest first |
| Critical, published in the last 24 hours | critical flaws (vendor advisories excluded) | highest score first |
| Everything else, latest change first | the rest | as "Latest change" |

"Last 7 days" counts back from when the data was written (`generated` in `index.json`), so a
phone copy that is hours old, or a device with a wrong clock, still groups the same way. The
other orders (Latest change, Newest published, Most severe, Exploited first, Highest exploit
chance, Most relevant) are unchanged and have no group headings.

On each card:

- the age is the item's own publication; "updated …" is added only next to a real update, and
  "added to CISA KEV …" on exploited flaws, so an old flaw never looks new;
- "Updated" notes are in plain words ("Severity rated 9.8 (NVD)", "Now known to be exploited");
  NVD's later analysis (product lists, weakness ids, score vector, references) is not shown and
  does not move an item up in "Latest change";
- "Fix available" when a fix is known (see `fix` in docs/data-format.md);
- titles that name neither product nor vendor start with the product, and long titles stop after
  three lines (the whole title is in the details).
- same-day repeats are folded: when several flaws share one title on one publication day (108 ×
  "Microsoft Office Word Remote Code Execution Vulnerability" on a Patch Tuesday, 206 IBM bulletins
  in one day), the first card in the chosen order stands for them and says "+ N more with this
  title, same day (severities)"; the list opens under it and each row opens its own details. A
  link to a folded item opens its list. Exploited flaws, news and breaches are never folded. On
  2026-12-01 this folded 6,713 of 53,013 cards. Search and filters run first, so a search for one
  CVE always finds it.
