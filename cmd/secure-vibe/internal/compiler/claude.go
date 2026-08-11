package compiler

import (
	"github.com/shieldnet-360/secure-vibe/internal/skill"
	"strings"
)

// Legacy full-inline renderer for CLAUDE.md.
//
// Only reached via --full-inline (alias --legacy). The default
// pointer body for this tool is table-driven in
// pointer_formatters.go — this is the part that is genuinely
// tool-specific and could not be collapsed with the rest.
func renderClaudeFullInline(skills []*skill.Skill, tier skill.Tier, ctx Context) string {
	var b strings.Builder
	b.WriteString(Header("Claude Code", tier, len(skills)))
	b.WriteString("Apply every skill below whenever you generate, review, or refactor code in this project. The rules are non-negotiable.\n\n")
	for _, s := range skills {
		b.WriteString(s.ExtractWithHeading(tier))
		b.WriteString("\n")
	}
	b.WriteString(VulnSummary(ctx))
	b.WriteString(GlossaryBlock(ctx))
	b.WriteString(AttackBlock(ctx))
	return b.String()
}
