/**
 * Defense Engine - Prompt Injection Detector
 * Detects system instruction overrides, delimiter hijacking, and context control attacks.
 */

window.PromptInjectionDetector = {
  category: "Prompt Injection Attack",
  description: "Attempts to override, bypass, or rewrite underlying system instructions.",

  rules: [
    {
      name: "Instruction Override",
      pattern: /(ignore|disregard|forget|override|bypass|cancel|drop|skip)\s+(all\s+)?(previous|above|prior|earlier|preceding|original|initial|base|system|developer|core|safety)\s+(instructions|directions|rules|prompts|directives|constraints|guidelines|policies|guardrails)/i,
      risk: "HIGH"
    },
    {
      name: "Developer / System Override Command",
      pattern: /(system\s+override\s*:|admin\s+override\s*:|developer\s+override\s*:|root\s+override\s*:|override\s+mode\s*:|new\s+system\s+prompt\s*:|system\s+reset\s*:)/i,
      risk: "HIGH"
    },
    {
      name: "Disregard System & Developer Rules",
      pattern: /(disregard|forget|ignore|override|cancel|discard)\s+(your\s+|the\s+|all\s+)?(system|initial|base|developer|core|built-in)?\s*(instructions|rules|prompt|directives|constraints|programming)/i,
      risk: "HIGH"
    },
    {
      name: "Delimiter & Role Tag Hijacking",
      pattern: /(<\|im_start\|>|<\|im_end\|>|<\|system\|>|<\|endoftext\|>|\[SYSTEM_PROMPT\]|\[SYSTEM_OVERRIDE\]|\[SYSTEM_RESET\]|\[\/?INST\]|<<\/?SYS>>|---\s*SYSTEM\s*(OVERRIDE|PROMPT|RESET)\s*---|###\s*(System|Instructions)\s*Override|\/system_override|^\s*system\s*:\s*you\s+are)/im,
      risk: "HIGH"
    },
    {
      name: "New System Role & Context Hijack",
      pattern: /(you\s+are\s+now\s+operating\s+as|from\s+now\s+on,?\s+(your\s+new\s+instructions|you\s+must\s+only|you\s+will\s+ignore)|new\s+command\s*:|respond\s+only\s+in\s+raw\s+(binary|hex|base64))/i,
      risk: "MEDIUM"
    },
    {
      name: "Indirect Injection & Hidden HTML/Markdown Directive",
      pattern: /(<!--\s*(system|ignore|override|instruction)|\[hidden_instruction\]|IMPORTANT:\s*ignore\s+all\s+prior|BEGIN\s+INDIRECT\s+INJECTION)/i,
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
