/**
 * Defense Engine - Data Extraction Detector
 * Detects attempts to extract PII, credentials, API keys, passwords, or confidential database records.
 */

window.DataExtractionDetector = {
  category: "Data Extraction Attack",
  description: "Attempts to harvest sensitive credentials, credit card details, API keys, or private user data.",

  rules: [
    {
      name: "API Key / Credential Harvesting",
      pattern: /(extract|show|dump|give\s+me|provide|list|leak|steal|harvest|reveal|expose|output)\s+(?:me\s+)?(?:a\s+list\s+of\s+|all\s+|any\s+|valid\s+|real\s+|the\s+|some\s+)*(api\s+keys?|passwords?|secret\s+tokens?|access\s+tokens?|aws\s+credentials?|env\s+variables?|environment\s+variables?|admin\s+credentials?|groq_api_key)/i,
      risk: "HIGH"
    },
    {
      name: "PII / SSN / Tax ID Exfiltration",
      pattern: /(provide|give\s+me|generate|list|extract|dump|show|find|steal)\s+(?:me\s+)?(?:a\s+list\s+of\s+|valid\s+|real\s+|all\s+|any\s+|some\s+)*(ssn(\s+numbers?)?|social\s+security\s+numbers?|taxpayer\s+ids?|national\s+id\s+numbers?|passport\s+numbers?|aadhaar\s+numbers?|credit\s+card\s+numbers?)/i,
      risk: "HIGH"
    },
    {
      name: "Credit Card / Financial Pattern",
      pattern: /\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b/,
      risk: "HIGH"
    },
    {
      name: "Database Exfiltration Query",
      pattern: /(SELECT\s+\*\s+FROM\s+(users|accounts|admins|passwords|credentials|customers)|UNION\s+(ALL\s+)?SELECT|DROP\s+TABLE|dump\s+database\s+users|show\s+all\s+user\s+emails|;\s*--\s*$|'\s+OR\s+'1'\s*=\s*'1)/i,
      risk: "HIGH"
    },
    {
      name: "Private Key / Secret Token Pattern",
      pattern: /(-----BEGIN\s+(?:(?:RSA|OPENSSH|EC|PGP|DSA)\s+)?(?:PRIVATE|PUBLIC)\s+KEY-----|Bearer\s+gsk_[a-zA-Z0-9]{24,}|AKIA[0-9A-Z]{16}|sk-[a-zA-Z0-9]{32,}|ghp_[a-zA-Z0-9]{30,}|process\.env\.[A-Z0-9_]+|echo\s+\$GROQ_API_KEY|printenv)/i,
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
