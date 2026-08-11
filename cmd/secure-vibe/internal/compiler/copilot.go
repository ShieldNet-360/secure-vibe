package compiler

import (
	"fmt"
	"github.com/shieldnet-360/secure-vibe/internal/skill"
	"strings"
)

// Legacy full-inline renderer for copilot-instructions.md.
//
// Only reached via --full-inline (alias --legacy). The default
// pointer body for this tool is table-driven in
// pointer_formatters.go — this is the part that is genuinely
// tool-specific and could not be collapsed with the rest.
func renderCopilotFullInline(skills []*skill.Skill, tier skill.Tier, ctx Context) string {
	var b strings.Builder
	b.WriteString(Header("GitHub Copilot", tier, len(skills)))
	b.WriteString("These instructions are applied to every suggestion Copilot makes in this\n")
	b.WriteString("repository. Follow the security rules below alongside any project style\n")
	b.WriteString("guidelines you have already received.\n\n")
	for _, s := range skills {
		fmt.Fprintf(&b, "### %s\n\n", s.Frontmatter.Title)
		fmt.Fprintf(&b, "%s. Category: %s. Severity: %s.\n\n", s.Frontmatter.Description, s.Frontmatter.Category, s.Frontmatter.Severity)
		writeMarkdownBullets(&b, "Required", s.Body.Always)
		writeMarkdownBullets(&b, "Forbidden", s.Body.Never)
		if tier != skill.TierMinimal {
			writeMarkdownBullets(&b, "Known false positives", s.Body.KnownFalsePositives)
		}
	}
	b.WriteString(VulnSummary(ctx))
	b.WriteString(GlossaryBlock(ctx))
	b.WriteString(AttackBlock(ctx))
	return b.String()
}

func writeMarkdownBullets(b *strings.Builder, label string, items []string) {
	if len(items) == 0 {
		return
	}
	fmt.Fprintf(b, "**%s:**\n", label)
	for _, item := range items {
		fmt.Fprintf(b, "- %s\n", item)
	}
	b.WriteString("\n")
}
