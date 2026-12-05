---
name: ap-primitives
description: Quick cheatsheet for `ap` CLI primitives (orient, search, read --symbol/--hashline, splice, sieve, guard, baton, recall).
---

# Agent Primitives (`ap`) Cheatsheet

Use `ap` to navigate, read, edit, and verify codebases with minimal context churn.

## Core Commands

```bash
# 1. Workspace orientation (<15ms structural map)
ap orient .

# 2. Filtered & AST-aware search
ap search "fn main" . --code-only --no-tests
ap search --ast "fetch($URL, $$$)" .

# 3. Symbol-level or Hashline-anchored reads
ap read --symbol handle_request src/server.rs
ap read --hashline src/server.rs --start 1 --end 80

# 4. Safe atomic edits
ap splice apply --hashline <patch-file>

# 5. Compressed command output & 6-gate verification
ap sieve run -- cargo test --workspace
ap guard verify
```
