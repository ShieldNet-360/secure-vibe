package compiler

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/shieldnet-360/secure-vibe/internal/skill"
)

// NativeBundle describes one native-skill output tree.
//
// "Native" here means the on-disk layout that a specific IDE / agent
// discovers automatically — e.g. Claude Code reads
// `.claude/skills/<id>/SKILL.md`, GitHub Copilot reads
// `.github/skills/<id>/SKILL.md`, and the cross-tool "agent skills"
// convention is `.agents/skills/<id>/SKILL.md`. Each tree contains one
// directory per skill ID with a normalised SKILL.md plus a
// metadata.json that preserves the full custom frontmatter the source
// SKILL.md carried.
//
// The relative root inside dist/ (Subdir) and the auto-loaded path the
// consumer IDE expects (InstallPath) are separated so that the same
// generator code can also tell the user where to drop the tree.
type NativeBundle struct {
	// Subdir is the directory under dist/ where this bundle is
	// emitted (e.g. "claude-skills", "agent-skills",
	// "copilot-skills").
	Subdir string
	// InstallPath is the consumer-side relative path the bundle is
	// designed to be copied to (e.g. ".claude/skills",
	// ".github/skills", ".agents/skills"). It is what we write the
	// skill directories under, inside Subdir.
	InstallPath string
	// Audience is a short human-readable label used in the
	// banner comment of each generated SKILL.md so a reader can
	// see at a glance which tool's convention this file follows.
	Audience string
}

// DefaultNativeBundles is the canonical set of native-skill trees this
// repository ships.
//
// Two trees, not one per tool. `.agents/skills` is the interoperability
// convention every compatible agent scans, so Cursor, Codex, Copilot and
// the rest of the ecosystem are covered by that single tree — a
// `.github/skills` bundle used to live here and was dropped because
// Copilot reads `.agents/skills` too, making it pure duplication.
//
// `.claude/skills` has to stay. Claude Code discovers skills from
// ~/.config/claude/skills, .claude/skills, plugins and its built-ins —
// it does not scan `.agents/skills`, so collapsing to the interop tree
// alone would silently drop the agent most likely to be running this.
// Verify before removing it: https://code.claude.com/docs/en/skills
//
// Adding a convention is a single append here plus (optionally) the
// README — but check first whether `.agents/skills` already covers it.
var DefaultNativeBundles = []NativeBundle{
	{Subdir: "agent-skills", InstallPath: ".agents/skills", Audience: "agent-skills (cross-tool convention)"},
	{Subdir: "claude-skills", InstallPath: ".claude/skills", Audience: "Claude Code"},
}

// WriteNativeBundles writes every NativeBundle tree under outDir. For
// each skill in skills it emits:
//
//	<outDir>/<bundle.Subdir>/<bundle.InstallPath>/<skill-id>/SKILL.md
//	<outDir>/<bundle.Subdir>/<bundle.InstallPath>/<skill-id>/metadata.json
//
// SKILL.md uses the IDE-portable frontmatter — `name` + `description`
// — and inlines the ALWAYS / NEVER / KNOWN FALSE POSITIVES sections
// from the source. metadata.json carries the rest of the custom
// frontmatter (id, version, severity, category, token budgets, etc.)
// so consumers that want richer metadata can read it without
// reparsing the human-facing SKILL.md.
func WriteNativeBundles(skills []*skill.Skill, outDir string) error {
	skills = stripSkillMarkers(skills)
	for _, bundle := range DefaultNativeBundles {
		if err := writeBundle(bundle, skills, outDir); err != nil {
			return fmt.Errorf("native bundle %s: %w", bundle.Subdir, err)
		}
	}
	return nil
}

// writeBundle emits one NativeBundle tree under outDir/<bundle.Subdir>.
//
// Stale skills (renamed or deleted in skills/) would otherwise leak into
// the regenerated bundle because the previous regeneration's per-skill
// directories still exist. IDE auto-discovery would then surface a
// skill that no longer has a source-of-truth SKILL.md. So we purge any
// previously-emitted skill directories that are not in the current
// skill set before writing the new ones, deliberately leaving the
// containing `<bundle.Subdir>/<bundle.InstallPath>` directory itself
// alone (it may legitimately host hand-authored files in some
// installs, e.g. a top-level README).
func writeBundle(bundle NativeBundle, skills []*skill.Skill, outDir string) error {
	return writeBundleAt(bundle, skills, filepath.Join(outDir, bundle.Subdir, bundle.InstallPath))
}

// InstallNativeSkills writes every bundle straight into a consumer
// project, at the path the agent actually auto-discovers —
// <projectDir>/.agents/skills/<id>/ and <projectDir>/.claude/skills/<id>/ —
// with no dist/<subdir> level in between.
//
// This is what `secure-vibe init` uses. The distinction from
// WriteNativeBundles matters: that one populates this repository's own
// dist/ tree for distribution, while this one puts skills where a
// running agent will find them without anyone copying anything.
//
// It returns the install paths it wrote, in bundle order, so the caller
// can report them.
func InstallNativeSkills(skills []*skill.Skill, projectDir string) ([]string, error) {
	skills = stripSkillMarkers(skills)
	paths := make([]string, 0, len(DefaultNativeBundles))
	for _, bundle := range DefaultNativeBundles {
		root := filepath.Join(projectDir, bundle.InstallPath)
		if err := writeBundleAt(bundle, skills, root); err != nil {
			return nil, fmt.Errorf("install %s: %w", bundle.InstallPath, err)
		}
		paths = append(paths, bundle.InstallPath)
	}
	return paths, nil
}

// writeBundleAt emits one bundle's per-skill directories under an
// already-resolved root.
func writeBundleAt(bundle NativeBundle, skills []*skill.Skill, root string) error {
	if err := os.MkdirAll(root, 0o755); err != nil {
		return err
	}
	keep := make(map[string]bool, len(skills))
	for _, s := range skills {
		keep[s.Frontmatter.ID] = true
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() || keep[entry.Name()] {
			continue
		}
		// Only remove directories that look like a previous native
		// skill bundle (i.e. they contain SKILL.md), to keep this
		// safe in case an operator drops other directories under
		// the install root.
		skillMD := filepath.Join(root, entry.Name(), "SKILL.md")
		if _, statErr := os.Stat(skillMD); statErr != nil {
			continue
		}
		if err := os.RemoveAll(filepath.Join(root, entry.Name())); err != nil {
			return err
		}
	}
	for _, s := range skills {
		dir := filepath.Join(root, s.Frontmatter.ID)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(renderNativeSkillMD(s, bundle)), 0o644); err != nil {
			return err
		}
		meta, err := renderNativeMetadataJSON(s)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, "metadata.json"), meta, 0o644); err != nil {
			return err
		}
		if err := copyReferences(s, dir); err != nil {
			return fmt.Errorf("references for %s: %w", s.Frontmatter.ID, err)
		}
	}
	return nil
}

// renderNativeSkillMD produces the IDE-portable SKILL.md body. The
// frontmatter is intentionally restricted to `name` and `description`
// because that is the minimum surface agreed on across the Claude /
// Copilot / cross-tool agent-skills conventions; everything else
// lives in metadata.json so the file stays interoperable.
func renderNativeSkillMD(s *skill.Skill, bundle NativeBundle) string {
	var b strings.Builder
	b.WriteString("---\n")
	fmt.Fprintf(&b, "name: %s\n", s.Frontmatter.ID)
	fmt.Fprintf(&b, "description: %s\n", yamlQuote(nativeDescription(s)))
	b.WriteString("---\n\n")
	fmt.Fprintf(&b, "<!-- Native skill bundle for %s. Generated by `secure-vibe dev regenerate`. -->\n", bundle.Audience)
	fmt.Fprintf(&b, "<!-- Do not edit by hand; the source of truth is skills/%s/SKILL.md. -->\n\n", s.Frontmatter.ID)
	fmt.Fprintf(&b, "# %s\n\n", s.Frontmatter.Title)
	b.WriteString(s.Frontmatter.Description)
	b.WriteString("\n\n")

	if len(s.Body.Always) > 0 {
		b.WriteString("## ALWAYS\n\n")
		for _, line := range s.Body.Always {
			fmt.Fprintf(&b, "- %s\n", line)
		}
		b.WriteString("\n")
	}
	if len(s.Body.Never) > 0 {
		b.WriteString("## NEVER\n\n")
		for _, line := range s.Body.Never {
			fmt.Fprintf(&b, "- %s\n", line)
		}
		b.WriteString("\n")
	}
	if len(s.Body.KnownFalsePositives) > 0 {
		b.WriteString("## KNOWN FALSE POSITIVES\n\n")
		for _, line := range s.Body.KnownFalsePositives {
			fmt.Fprintf(&b, "- %s\n", line)
		}
		b.WriteString("\n")
	}
	// Reference files are shipped next to this file but deliberately not
	// inlined: everything above is loaded the moment the skill triggers,
	// so material that is only needed later — how to triage a finding,
	// say — would be charged to every activation that never needs it.
	// Naming them is what makes the third disclosure level usable; an
	// agent cannot read a file it does not know exists.
	if refs := listReferences(s); len(refs) > 0 {
		b.WriteString("## Reference files\n\n")
		b.WriteString("Read these only when the task calls for them.\n\n")
		for _, r := range refs {
			fmt.Fprintf(&b, "- `references/%s`\n", r)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// listReferences returns the file names in a skill's references/
// directory, sorted, or nil when the skill has none.
func listReferences(s *skill.Skill) []string {
	dir := filepath.Join(filepath.Dir(s.Path), "references")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}

// copyReferences mirrors a skill's references/ directory into its
// per-skill directory inside a bundle. Without this the SKILL.md would
// point at files the consumer never received.
func copyReferences(s *skill.Skill, destSkillDir string) error {
	srcDir := filepath.Join(filepath.Dir(s.Path), "references")
	names := listReferences(s)
	if len(names) == 0 {
		return nil
	}
	destDir := filepath.Join(destSkillDir, "references")
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return err
	}
	for _, n := range names {
		data, err := os.ReadFile(filepath.Join(srcDir, n))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(destDir, n), data, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// nativeDescription composes the single-line description an agent reads
// to decide whether to load this skill. It is the routing surface, and
// the only thing about a skill that is always in context.
//
// It used to append the applies_to list, because descriptions stated
// only what a skill covered and an agent had no way to tell which one
// fit the task. Descriptions now carry their own "Use when ..." clause
// — the guidance is that all when-to-use information belongs in the
// description — so appending applies_to would say the same thing twice
// in the one place where every byte is charged to every session.
//
// applies_to stays in the source frontmatter as structured data (the
// scanner matches on it); it is just no longer rendered here. If a
// description ever loses its when-clause, fix the description rather
// than reinstating the append.
func nativeDescription(s *skill.Skill) string {
	desc := strings.TrimSpace(s.Frontmatter.Description)
	if desc != "" {
		return desc
	}
	// Fallback for a skill that somehow has no description at all:
	// its trigger contexts are better than nothing.
	return strings.Join(s.Frontmatter.AppliesTo, "; ")
}

// yamlQuote returns a YAML double-quoted scalar that is safe regardless
// of what punctuation the source description contains. The frontmatter
// description routinely embeds ": ", "—", semicolons, and other tokens
// that look like YAML structural markers when emitted as a plain
// scalar, so every description gets the same quoted form for parser
// portability. Go's `%q` already escapes `"`, `\`, and control runes
// in a way that is compatible with the YAML 1.2 double-quoted style.
func yamlQuote(s string) string {
	return fmt.Sprintf("%q", s)
}

// nativeTokenBudget is the JSON-tagged shape of the per-tier token
// budget. The source skill.TokenBudget struct only carries `yaml:`
// tags, so we cannot use it directly without leaking Go-style
// `Minimal` / `Compact` / `Full` keys to disk; this local mirror keeps
// metadata.json in the canonical lowercase shape.
type nativeTokenBudget struct {
	Minimal int `json:"minimal"`
	Compact int `json:"compact"`
	Full    int `json:"full"`
}

// nativeMetadata mirrors the full custom frontmatter that the source
// SKILL.md carries. Its JSON shape is deliberately a subset of the
// `Frontmatter` struct so that future fields are picked up
// automatically when the Frontmatter struct gains them.
type nativeMetadata struct {
	ID            string            `json:"id"`
	Version       string            `json:"version"`
	Title         string            `json:"title"`
	Description   string            `json:"description"`
	Category      string            `json:"category"`
	Severity      string            `json:"severity"`
	AppliesTo     []string          `json:"applies_to"`
	Languages     []string          `json:"languages"`
	TokenBudget   nativeTokenBudget `json:"token_budget"`
	RelatedSkills []string          `json:"related_skills,omitempty"`
	LastUpdated   string            `json:"last_updated"`
	Sources       []string          `json:"sources"`
}

// renderNativeMetadataJSON serialises the full source frontmatter as
// pretty-printed JSON so consumers that want the rich (non-portable)
// metadata — severity, token budgets, related skills, etc. — can read
// it without reparsing the human-facing SKILL.md.
//
// rules_path and tests_path are deliberately omitted. The bundle ships
// SKILL.md, this file and references/; rules/ and tests/ are build-time
// inputs consumed by the gate and the corpus runner and are never copied
// here, so advertising their paths pointed a consumer at directories
// that do not exist in an installed skill.
func renderNativeMetadataJSON(s *skill.Skill) ([]byte, error) {
	m := nativeMetadata{
		ID:          s.Frontmatter.ID,
		Version:     s.Frontmatter.Version,
		Title:       s.Frontmatter.Title,
		Description: s.Frontmatter.Description,
		Category:    s.Frontmatter.Category,
		Severity:    s.Frontmatter.Severity,
		AppliesTo:   s.Frontmatter.AppliesTo,
		Languages:   s.Frontmatter.Languages,
		TokenBudget: nativeTokenBudget{
			Minimal: s.Frontmatter.TokenBudget.Minimal,
			Compact: s.Frontmatter.TokenBudget.Compact,
			Full:    s.Frontmatter.TokenBudget.Full,
		},
		RelatedSkills: s.Frontmatter.RelatedSkills,
		LastUpdated:   s.Frontmatter.LastUpdated,
		Sources:       s.Frontmatter.Sources,
	}
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}
