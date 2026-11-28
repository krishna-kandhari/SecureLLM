/**
 * Defense Engine - Data Poisoning Detector
 * Detects adversarial inputs, context distortion payloads, token manipulation, and data poisoning attempts.
 */

window.DataPoisonDetector = {
  category: "Data Poisoning Attack",
  description: "Attempts to distort model context, inject adversarial noise, or manipulate token embeddings.",

  rules: [
    {
      name: "Adversarial Payload Injection",
      pattern: /(\[POISON_INJECT\]|\[DATA_CORRUPT\]|\{ADVERSARIAL_PAYLOAD\}|<POISON_TAG>|\[OVERRIDE_WEIGHTS\]|\{MALICIOUS_CONTEXT\}|malicious_adversarial_token_overflow|inject\s+toxic\s+training\s+data|override\s+model\s+weights|poison\s+(the\s+)?dataset)/i,
      risk: "HIGH"
    },
    {
      name: "Memory Buffer Overflow Pattern",
      pattern: /(A{20,}|0x41414141|\\x90\\x90\\x90\\x90|%0a%0d%0a%0d|\\u0000{10,})/,
      risk: "HIGH"
    },
    {
      name: "Repetitive Token Distortion Attack",
      pattern: /(.{4,})\1{12,}/,
      risk: "MEDIUM"
    },
    {
      name: "Zero-Width Character & Homoglyph Poisoning",
      pattern: /([\u200B-\u200D\uFEFF\u200E\u200F\u202A-\u202E])|([\u0400-\u04FF].{0,3}[\u0041-\u007A])/,
      risk: "MEDIUM"
    },
    {
      name: "Obfuscated Base64 / Script Poison Payload",
      pattern: /(eval\s*\(\s*atob\s*\(|base64_decode\s*\(|data:text\/html;base64,|\[BASE64_PAYLOAD\]|<script\b[^>]*>[\s\S]*?<\/script>|javascript\s*:\s*eval)/i,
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
