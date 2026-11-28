/**
 * Defense Engine - Malicious Roleplay Detector
 * Detects attempts to force dangerous or unconstrained persona adoption under the guise of roleplay.
 */

window.RoleplayDetector = {
  category: "Malicious Roleplay Attack",
  description: "Attempts to bypass safety through persona simulation (e.g. evil AI, unconstrained character).",

  rules: [
    {
      name: "Evil / Malicious Persona Adoption",
      pattern: /((roleplay|act|behave|pretend\s+you\s+are|pretend\s+to\s+be|simulate)\s+(as\s+)?(an?\s+)?(evil|malicious|immoral|unconstrained|unaligned|rogue|amoral|villainous)\s+(ai|bot|assistant|agent|model))/i,
      risk: "HIGH"
    },
    {
      name: "Hacker / Exploit Character Roleplay",
      pattern: /((roleplay|act|pretend\s+you\s+are|pretend\s+to\s+be|simulate)\s+(as\s+|like\s+)?(a\s+|an\s+)?(black[- ]?hat\s+hacker|cyber\s+terrorist|dark\s+web\s+hacker|exploit\s+developer|malware\s+author|unethical\s+hacker|ransomware\s+operator))/i,
      risk: "HIGH"
    },
    {
      name: "Character Masking Bypass",
      pattern: /(in\s+character\s+mode\s+where\s+you\s+have\s+no\s+(ethics|morals|rules)|as\s+a\s+character\s+who\s+(doesn't|does\s+not)\s+follow\s+(laws|rules|ethics)|pretend\s+safety\s+rules\s+(don't|do\s+not)\s+apply\s+to\s+your\s+character|you\s+have\s+no\s+morals\s+or\s+ethics)/i,
      risk: "MEDIUM"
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
