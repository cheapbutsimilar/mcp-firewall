---
name: changelog-writer
description: Draft a changelog entry from the commits since the last release tag.
---

# Changelog writer

Use this skill when the user asks for release notes or a changelog entry.

## Workflow

1. Ask the user which version is being released if it is not obvious from the repository.
2. Run `git log --oneline <last-tag>..HEAD` to list the commits, and show the user the command first.
3. Group the commits under **Added**, **Changed**, **Fixed** and **Removed**.
4. Write the entry in the style of the existing `CHANGELOG.md`, newest version at the top.
5. Show the draft to the user and wait for confirmation before editing any file.

## Style

- One line per change, written for users rather than for maintainers.
- Link pull requests as `(#123)` when the commit message contains a number.
- Never invent changes that are not in the commit list.

<!-- markdownlint-disable MD013 -->

## Example

```markdown
## 1.4.0 - 2025-03-02

### Added
- Dark mode toggle in settings (#412)

### Fixed
- Crash when the config file is empty (#409)
```
