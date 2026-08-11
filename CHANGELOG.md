# Changelog

## v2.0.0 — 2026-08-11

Skills stop being something the CLI serves and become something your agent
discovers. That is the whole release; everything below follows from it.

### Breaking

**`init` installs native Agent Skills instead of writing a pointer file.**

```
secure-vibe init --tool claude
  ->  .agents/skills/<id>/SKILL.md   (33 skills)
  ->  .claude/skills/<id>/SKILL.md   (33 skills)
```

Previously it wrote `CLAUDE.md`, `.cursorrules`, `AGENTS.md` and friends — a
file that listed the skills and told the agent to go open
`skills/<id>/SKILL.md`. Nothing made that happen. A native skill's body is
loaded by the host when its description matches the task, so the loading is no
longer left to the agent's goodwill.

Two trees, not one. `.agents/skills` is the interoperability convention that
Cursor, Codex, Copilot and the wider ecosystem scan. `.claude/skills` is
separate because Claude Code discovers skills from `~/.config/claude/skills`,
`.claude/skills`, plugins and its built-ins — it does not read the interop
path, so shipping only `.agents/skills` would silently drop it.

*Migration:* re-run `secure-vibe init --tool <ide>`. To keep the old file, pass
`--full-inline`. The `.github/skills` bundle is gone; Copilot reads
`.agents/skills`.

**`search_skills` and `get_skill` are removed from the MCP server (20 → 18
tools).**

`search_skills` matched the entire query as one substring, so any multi-word
phrasing returned nothing at all — `"upload avatar"` found nothing despite
`file-upload-security` existing, and the skill was never seen. `get_skill`
returned the same bytes a file read would, and verified no signature doing it
(that happens in the updater, at install time), so the round-trip bought
nothing.

*Migration:* read `skills/<skill-id>/SKILL.md` directly. Every skill is listed
with its description in the generated pointer file, and installed as a native
skill by `init`. MCP keeps what a file cannot do: scanners, vulnerability
lookups, live probes, the gate.

**`--tool windsurf` is no longer accepted.**

Cognition folded the Windsurf editor into Devin Desktop on 2026-06-02, so the
target named a product that no longer ships.

*Migration:* use `--tool devin`, or nothing at all — native skills cover it.

### Changed

- **All 33 skill descriptions rewritten** to state both what the skill covers
  and when to reach for it. The description is now the entire routing surface —
  it is what an agent reads before deciding — and only 2 of 33 previously said
  anything about when. `applies_to` stays in frontmatter as structured data the
  scanner matches on, but is no longer appended to the rendered description,
  which would say the same thing twice.
- **The knowledge-LEARN nudge moved** from the `get_skill` response into the
  generated pointer file. Nothing intercepts a file read the way an RPC
  response could, so it has to be in context up front or the loop never fires.
- **The per-tool pointer formatters collapsed** from six Go types into one
  table-driven formatter (448 → 379 lines). Their bodies differed by six lines.
  Each tool keeps its own legacy full-inline renderer, since those genuinely
  differ.

### Notes

`SECURITY-SKILLS.md` is unchanged: it is not a pointer file but the single-file
human reference that inlines every skill body on purpose.
