# OSCAL component definition for Grundschutz++

[`docs/oscal/acl2-component-definition.json`](oscal/acl2-component-definition.json)
describes, in the machine-readable format OSCAL (Open Security Controls
Assessment Language, NIST, version 1.1.2), how libadacrypt supports the
requirements of the BSI catalogue **Grundschutz++** (Anwenderkatalog)
when an institution uses the library in its software.

## What it is for

Grundschutz++ certifies the information security management of an
institution, not a product. An institution that builds or operates
software with libadacrypt has to show how its requirements are met. A
component definition is the form in which a supplier states what its
component contributes: the institution's tools (for example the BSI's
Stand-der-Technik-Bibliothek and OSCAL editors) import it into the
institution's system security plan, instead of each user writing the
same text again.

For every requirement it lists:

- the requirement (`control-id` from the catalogue, with its German
  title);
- what libadacrypt does to meet or support it (`description`);
- what remains the application's or institution's part (`remarks`,
  "Responsibility of the application: ...");
- the evidence in this repository (`links` to the documents in
  `back-matter`).

It covers 35 requirements of the groups key management
(Schlüsselmanagement), software development (Entwicklung), changes and
tests (Änderungen und Tests) and vulnerability management (Management von
Schwachstellen). It is a statement of the project, not an assessment by
the BSI.

## How it is kept true

The catalogue is referenced at a fixed commit of
[BSI-Bund/Stand-der-Technik-Bibliothek](https://github.com/BSI-Bund/Stand-der-Technik-Bibliothek),
so the `control-id`s cannot drift. CI checks on every change
(`tools/check_oscal.py --fetch-catalog`, job "Changes"):

- valid against NIST's OSCAL 1.1.2 schema for component definitions
  (kept in `tools/oscal/`);
- every `control-id` exists in that catalogue;
- its version is the version in `alire.toml`, so every release states the
  version it describes;
- every link resolves, to a back-matter resource or to a file of this
  repository;
- `tools/test_check_oscal.sh` shows that the check refuses each kind of
  error.

A change that alters a practice the definition describes updates it in
the same pull request; a new version of the catalogue is adopted in a
pull request of its own (new commit in the back-matter, check that every
requirement still exists and means the same).
