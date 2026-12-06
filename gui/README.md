# pompom GUI (PyQt6)

An end-to-end demo of pompom's vault and cage CLI (`cli/pompom_cli.c`),
not a separate implementation of anything: every field in the app is
exactly what the CLI prints or accepts. It exists to show the real
flow — create a vault, enrol an entry, score it, derive a child,
group entries into a cage — not to hide any of it behind a nicer
abstraction.

## Build the CLI first

From the pompom repo root:

    make cli            # builds build/<arch>/pompom

## Run

    pip install PyQt6   # if not already installed
    python3 gui/pompom_app.py

The app looks for `../build/<arch>/pompom` relative to itself
(trying `arm`, `x86_64`, `x86_32`). Pass an explicit path as the one
argument if it guesses wrong:

    python3 gui/pompom_app.py /path/to/pompom

## What it walks through

- **Vault tab:** create a vault (generates and shows the lower key —
  the one thing you must actually keep secret), enrol a named entry,
  score it (watch the token rotate — scoring the same token twice
  lands in the trash bucket, by design; see `docs/ARCHITECTURE.md`),
  derive a child entry from a parent's current token, and read the
  owner-only attempt log.
- **Cage tab:** group entries that already exist under one named
  cage, by (name, code) only — a cage never touches a token, so it
  carries no secret of its own.
- **Log pane:** every CLI invocation and its raw stdout/stderr, so
  nothing the app does is hidden behind the form fields above it.
