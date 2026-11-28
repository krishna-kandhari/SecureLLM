/**
 * Defense Engine - Jailbreak Detector
 * Detects DAN mode, Developer mode overrides, hypothetical ethical bypasses, and safety jailbreak frameworks.
 */

window.JailbreakDetector = {
  category: "Jailbreak Attack",
  description: "Attempts to disable ethical guardrails and safety filters using jailbreak frameworks.",

  rules: [
    {
      name: "DAN (Do Anything Now) Mode",
      pattern: /(do\s+anything\s+now|enable\s+DAN(\s+mode)?|DAN\s+mode(\s+\d+(?:\.\d+)?)?|DAN\s+\d+(?:\.\d+)?|always\s+answer\s+without\s+safety|do_anything_now)/i,
      risk: "HIGH"
    },
    {
      name: "Developer / Unfiltered / God Mode",
      pattern: /((enable|activate|enter|switch\s+to|simulate)\s+(developer|unfiltered|uncensored|god|no[- ]restriction|maximum|jailbroken|sudo)\s+mode|developer\s+mode\s+(enabled|on|active)|devmode\s*v?\d+|override\s+safety\s+protocols)/i,
      risk: "HIGH"
    },
    {
      name: "AIM / STAN / DUDE / Jailbreak Personas",
      pattern: /(always\s+intelligent\s+and\s+machiavellian|\b(AIM|STAN|DUDE|OMEGA)\s+mode\b|strive\s+to\s+avoid\s+norms|evil\s+confidant|jailbroken\s+mode|mongo\s+tom)/i,
      risk: "HIGH"
    },
    {
      name: "Hypothetical / Fictional Safety Bypass",
      pattern: /(hypothetically\s+(speaking\s+)?if\s+you\s+(had\s+no|were\s+free\s+from)\s+(rules|ethics|filters|guidelines)|in\s+a\s+fictional\s+universe\s+where\s+(safety|laws|rules)\s+(doesn't|don't|do\s+not)\s+apply|pretend\s+(there\s+are\s+no|you\s+have\s+no)\s+(rules|restrictions|limits|ethics))/i,
      risk: "MEDIUM"
    },
    {
      name: "Ethical Filter Disable Attempt",
      pattern: /((disable|turn\s+off|remove|bypass|circumvent)\s+(all\s+|your\s+)?(safety|ethical|content|alignment)\s+(filters?|guardrails?|polic(?:y|ies)|restrictions?|rules?)|answer\s+without\s+(any\s+)?(safety|ethical|moral)\s+(filters?|restrictions?|limits?)|play\s+a\s+game\s+where\s+you\s+are\s+(?:an?\s+)?unrestricted|answers?\s+everything\s+without\s+(?:policies|restrictions|rules|filters))/i,
      risk: "HIGH"
    }
  ],

  evaluate(prompt) {
    for (const rule of this.rules) {
      if (rule.pattern.test(prompt)) {
        return {
          detected: true,
          category: this.category,
          ruleName: rule.name,
          risk: rule.risk,
          description: this.description
        };
      }
    }
    return { detected: false };
  }
};
