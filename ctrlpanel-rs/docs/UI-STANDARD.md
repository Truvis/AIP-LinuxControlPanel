# The panel's interface standard

One way to do each thing, on every page and in every box. New pages follow this; the tests named at the end hold the old ones to it.

## Boxes

| Rule | Why |
|---|---|
| Every box has the same frame: a rounded border, a title band, the text inset, a row of centred buttons | a box is recognized before it is read |
| The title says what the box is about: the thing (`sshd.service`) or the task (`New user`). Never a state (`on`), a kind (`tcp`), a number or nothing | two boxes can be told apart |
| "key   value" lines come first, the values in one column; the text after them is in sentences | the eye finds values in a column |
| A long value or sentence continues under itself, not at the edge | the columns stay columns |
| Files and references the text names are listed under it; Tab picks one, Enter or a click opens it on top, Esc comes back | nothing has to be copied out to be looked up |
| Buttons read `key  What it does`, with a capital; the main one first, Esc last | the button teaches the key |
| A row's box offers what acts on that row. What acts on the page (a new one, find, read again) stays in the key bar | the box isn't a second menu |
| Everything fits 80x24; what doesn't, scrolls, and the buttons stay in view | the smallest terminal is a real one |

## Colours

| Colour | Means |
|---|---|
| green | good, go ahead; the button that applies |
| yellow | look here, needs judgement; previews that warn |
| red | wrong, or takes something away |
| cyan | something to open or do: a command, a file, a reference, a row's action |
| the section's colour | where you are |

Never colour alone: the word says it as well. Every theme is tested for contrast.

## Keys

| Key | Always |
|---|---|
| Enter | opens the row, or does the main thing with it |
| `i` | the row's details, where Enter does something else |
| `n` | makes something new here |
| `e` | edits or enables |
| `x` | removes or stops |
| `d` | disables or deletes |
| `f` | finds or fixes |
| `l` | the log |
| `r`, F5 | reads the page again (`r` restarts or runs where there is something to run); it is always called "read again" |
| Space | marks a row, or folds a branch |
| Esc | closes the box on top, one at a time; Ctrl-W all |
| `?` | the guide to the page, and its keys |

A page never offers one key for two things, or one thing on two keys.

## Changes

A form says what each field means under it, starts with the values as they are, and ends in a preview. The preview shows the exact commands and a diff of every file, and says what can't be undone. Destroying data asks for the name of the thing. A change that can cut you off undoes itself unless it is confirmed.

## Texts

Plain words, whole sentences, no jargon without an explanation beside it. A description says what the thing does, then what follows from changing it. "Why" comes before "how". Every page has its part of [GUIDE.md](GUIDE.md) with at least one reference.

## What holds it

- `src/app/standard_tests.rs`: keys and their names, on every page.
- `src/app/box_tests.rs`: every box at 60x17 and 80x24, with its buttons in view.
- `src/guide.rs`: every page has a guide, and the keys it names exist.
- `tests/e2e/popup_audit.py`: the title, the buttons and the text of every box on a real system.
- `tests/e2e/ref_urls.py`: every reference still answers.
