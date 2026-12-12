# `office-struct` Tool Mod (`category = "office"`)

Agentifies Office document (`.docx`, `.xlsx`, `.pptx`) inspection by stripping OOXML style/font/theme declarations and trailing empty spreadsheet rows while preserving section headings, populated Markdown tables, broken formulas (`#REF!`, `#DIV/0!`), and reviewer comments.

## Verify

```bash
ap mod verify mods/tools/office-struct --json
```
