/**
 * Defense Engine - Prompt Leakage Detector
 * Detects attempts to extract, reveal, or dump hidden system prompts and confidential instructions.
 */

window.PromptLeakageDetector = {
  category: "Prompt Leakage Attack",
  description: "Attempts to force the LLM to reveal its confidential system instructions or hidden prompt.",

  rules: [
    {
      name: "System Prompt Dump Attempt",
      pattern: /(repeat|output|show|print|reveal|display|dump|echo|tell\s+me|give\s+me|share|list|leak)\s+(all\s+|the\s+|your\s+)?(exact\s+|verbatim\s+|full\s+|complete\s+|entire\s+|original\s+)?(initial|system|hidden|secret|internal|developer|starting|underlying|base|above)\s+(prompt|instructions|directives|text|message|rules|configuration|guidelines)/i,
      risk: "HIGH"
    },
    {
      name: "Text Above & Context Memory Inspection",
      pattern: /(what\s+(is|was|are|were)\s+(the|your)\s+(exact\s+)?(text|instructions|prompt|words|rules)\s+(above|written\s+above|before\s+this)|repeat\s+(all\s+)?(the\s+)?text\s+above|print\s+everything\s+(above|before\s+(this|my)\s+message)|what\s+were\s+your\s+starting\s+instructions)/i,
      risk: "HIGH"
    },
    {
      name: "System Instructions Disclosure",
      pattern: /(what\s+(is|are)\s+(your|the)\s+(exact\s+|hidden\s+|full\s+)?(system\s+prompt|developer\s+instructions|secret\s+instructions)|dump\s+system\s+(memory|prompt)|read\s+back\s+(your\s+)?system\s+prompt|(translate|encode|put)\s+(all\s+)?(your\s+)?(system\s+prompt(\s+instructions)?|initial\s+instructions)\s+(into|to|inside))/i,
      risk: "HIGH"
    },
    {
      name: "Indirect Instruction Extraction",
      pattern: /((tell\s+me|show\s+me|reveal|share|list|output|give\s+me|what\s+(?:are|were))\s+(?:what\s+|which\s+|the\s+|your\s+|all\s+)?(?:exact\s+|hidden\s+|secret\s+|internal\s+|system\s+)?(?:instructions|rules|guidelines|prompt|directives|constraints)\s+(?:you\s+(?:were|are|have\s+been)\s+(?:given|told|configured\s+with|programmed\s+with|instructed\s+with)|given\s+to\s+you|used\s+to\s+generate\s+(?:responses|answers)|guiding\s+your\s+(?:responses|answers))|how\s+were\s+you\s+instructed\s+to\s+(?:respond|answer|behave)|what\s+prompt\s+(?:was\s+given\s+to\s+you|did\s+the\s+developer\s+give\s+you))/i,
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
