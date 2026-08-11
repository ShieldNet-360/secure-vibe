package compiler

import (
	"fmt"
	"github.com/shieldnet-360/secure-vibe/internal/skill"
	"strings"
)

// Legacy full-inline renderer for AGENTS.md.
//
// Only reached via --full-inline (alias --legacy). The default
// pointer body for this tool is table-driven in
// pointer_formatters.go — this is the part that is genuinely
// tool-specific and could not be collapsed with the rest.
// renderAgentsFullInline is the pre-v2 monolithic AGENTS.md output. It
// inlines every skill body and remains available via
// `secure-vibe dev regenerate --full-inline` (alias `--legacy`).
func renderAgentsFullInline(skills []*skill.Skill, tier skill.Tier, ctx Context) string {
	var b strings.Builder
	b.WriteString(Header("AGENTS.md (Codex / OpenAI agents)", tier, len(skills)))
	b.WriteString("Operating contract: you are an autonomous coding agent. Treat the skills\n")
	b.WriteString("below as binding constraints on every commit, PR, or refactor you produce.\n\n")
	for _, s := range skills {
		fmt.Fprintf(&b, "## Skill: %s\n", s.Frontmatter.Title)
		fmt.Fprintf(&b, "Applies to: %s\n\n", strings.Join(s.Frontmatter.AppliesTo, "; "))
		writeMarkdownBullets(&b, "Always", s.Body.Always)
		writeMarkdownBullets(&b, "Never", s.Body.Never)
		if tier != skill.TierMinimal {
			writeMarkdownBullets(&b, "Known false positives", s.Body.KnownFalsePositives)
		}
		if tier == skill.TierFull && s.Body.Context != "" {
			b.WriteString("**Context:**\n\n")
			b.WriteString(s.Body.Context)
			b.WriteString("\n\n")
		}
	}
	b.WriteString(VulnSummary(ctx))
	b.WriteString(GlossaryBlock(ctx))
	b.WriteString(AttackBlock(ctx))
	return b.String()
}
