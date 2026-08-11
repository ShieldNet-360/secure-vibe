package compiler

import (
	"github.com/shieldnet-360/secure-vibe/internal/skill"
)

// pointerFormatter is every per-tool distribution file except
// SECURITY-SKILLS.md.
//
// There used to be one Go type per tool — claudeFormatter,
// cursorFormatter, copilotFormatter, and so on — because each IDE has
// its own "file I always read" convention and we needed to write the
// same content under seven different names. The bodies those types
// produced differed by six lines: the filename in the heading, the two
// `#` banner lines some formats want, and one phrase naming the
// audience. Everything else came from the same RenderPointer call.
//
// So the pointer half is a table now, and only the legacy full-inline
// half stays per-tool — those genuinely differ (Claude inlines whole
// skill bodies, Cline emits REQUIRE/REJECT/ALLOW lines, and so on).
type pointerFormatter struct {
	name       string
	outputName string
	tier       skill.Tier
	spec       PointerSpec
	// fullInline renders the pre-v3 monolithic output for this tool.
	// It is only reached via --full-inline (alias --legacy) and is the
	// one part of a formatter that is really tool-specific.
	fullInline func(skills []*skill.Skill, tier skill.Tier, ctx Context) string
}

func (f pointerFormatter) Name() string            { return f.name }
func (f pointerFormatter) OutputName() string      { return f.outputName }
func (f pointerFormatter) DefaultTier() skill.Tier { return f.tier }

func (f pointerFormatter) Format(skills []*skill.Skill, tier skill.Tier, ctx Context) string {
	if ctx.fullInline() {
		return f.fullInline(skills, tier, ctx)
	}
	return RenderPointer(f.spec, skills)
}

// newPointerFormatter builds one entry of the table above. outputName is
// duplicated into the spec because the pointer body prints the filename
// in its own heading, so an LLM reading the file can tell which surface
// it is looking at.
func newPointerFormatter(
	name, outputName, audience, commentPrefix string,
	tier skill.Tier,
	fullInline func([]*skill.Skill, skill.Tier, Context) string,
) pointerFormatter {
	return pointerFormatter{
		name:       name,
		outputName: outputName,
		tier:       tier,
		spec: PointerSpec{
			OutputFile:    outputName,
			Audience:      audience,
			CommentPrefix: commentPrefix,
		},
		fullInline: fullInline,
	}
}

// The per-tool pointer surfaces.
//
// Windsurf is deliberately absent. Cognition folded the Windsurf editor
// into Devin Desktop on 2026-06-02, so a `.windsurfrules` target names a
// product that no longer ships; its users are covered by the devin
// entry, and by native skills either way.
var (
	claudeFormatter = newPointerFormatter(
		"claude", "CLAUDE.md", "this Claude Code project", "",
		skill.TierCompact, renderClaudeFullInline)

	cursorFormatter = newPointerFormatter(
		"cursor", ".cursorrules", "this Cursor workspace", "# ",
		skill.TierCompact, renderCursorFullInline)

	copilotFormatter = newPointerFormatter(
		"copilot", "copilot-instructions.md", "this GitHub Copilot repository", "",
		skill.TierCompact, renderCopilotFullInline)

	agentsFormatter = newPointerFormatter(
		"agents", "AGENTS.md", "this Codex / OpenAI agents project", "",
		skill.TierCompact, renderAgentsFullInline)

	devinFormatter = newPointerFormatter(
		"devin", "devin.md", "this Devin workspace", "",
		skill.TierFull, renderDevinFullInline)

	clineFormatter = newPointerFormatter(
		"cline", ".clinerules", "this Cline / OpenCode workspace", "# ",
		skill.TierCompact, renderClineFullInline)
)
