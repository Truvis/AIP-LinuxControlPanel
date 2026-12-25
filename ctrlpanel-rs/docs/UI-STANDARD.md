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
| The main button of a form says what Enter does with it: Preview, or where nothing is previewed the thing itself (Search, Collect, Show, Write, Log in), or Next where another form follows | "Preview" that doesn't lead to one is a broken promise |
| What isn't possible for this row isn't offered: nothing to take back, no button that takes back | a button that only refuses teaches nothing |
| In a form, the values stand in a column with what each means beside it | they are compared, not read |
| A row's box offers what acts on that row. What acts on the page or on everything (a new one, find, read again, upgrade all) stays in the key bar | the box isn't a second menu, and "Upgrade" on one package's box would mean that package |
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
| `r`, F5 | reads the page again (`r` restarts or runs where there is something to run); it is always called "read again". A key that asks a server or runs a command first says so instead ("refresh the package lists") |
| Space | marks a row, or folds a branch |
| Esc | closes the box on top, one at a time; Ctrl-W and ✕ all, but never one with unsaved text or a change that runs |
| `?` | the guide to the page, and its keys |

A page never offers one key for two things, or one thing on two keys. A label says what the key does, and to how much: "upgrade all", "switch the boolean" for a key that switches both ways.

## Pages

| Rule | Why |
|---|---|
| A page's name fits the sidebar whole, at most 17 characters | cut names look alike |
| A tab of the Show bar names its key: `Logins (l)` | the bar says "the key in brackets" |
| An empty list says why it is empty and what to do | nothing can mean "good", "not read" and "not installed" |
| A list that something was just added to shows it, selected | what was made is where one looks |
| A long job says what it is doing now, and one that writes says so and where. Esc, Ctrl-W and ✕ stop it, and what it wrote goes; one that is past stopping says so, and shows its result | half a result looks like a whole one, and "cancelled" has to be true |
| Work that fails brings back the box it was asked from, with what was typed in it | nothing is typed twice |

## Changes

A form says what each field means under it, starts with the values as they are, and ends in a preview. The preview shows the exact commands and a diff of every file, and says what can't be undone. Destroying data asks for the name of the thing. A change that can cut you off undoes itself unless it is confirmed.

## Texts

Plain words, whole sentences, no jargon without an explanation beside it. A description says what the thing does, then what follows from changing it. "Why" comes before "how". Every page has its part of [GUIDE.md](GUIDE.md) with at least one reference.

## What holds it

- `src/app/standard_tests.rs`: keys and their names, tabs, page names and columns, on every page.
- `src/app/box_tests.rs`: every box at 60x17 and 80x24, with its buttons in view; what closing one stops and keeps; addresses on every row they take.
- `src/guide.rs`: every page has a guide, and the keys it names work on that page.
- `tests/e2e/popup_audit.py`: the title, the buttons and the text of every box on a real system.
- `src/security/tests.rs`: every check has a reference that opens.
- `tests/e2e/ref_urls.py`: every reference still answers, and the place in the page it names is there.
