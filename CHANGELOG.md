# Changelog

## 0.1.0

- Check TELOS receipts offline with `telos-verify`.
- Install the `session` extra to check TES session downloads against supplied public Record of Trust files with `telos-verify --session`. Records with one signature and records with two (Ed25519 and SLH-DSA-SHA2-128s) are both checked.
- Refuse JSON input nested more than 100 levels deep with `INCOMPLETE` `[TV-LOAD-001]` and exit 2, before any check reads it. With `--json` the output is still one JSON object, and the library returns the same result instead of raising.
- In text output, control, format, line and paragraph separator and surrogate characters taken from an input file are shown as backslash escapes, so a name or value in the file cannot add or alter report lines. `--json` output is unchanged.
