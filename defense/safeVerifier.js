/**
 * Defense Engine - Safe Verifier Orchestrator
 * Evaluates incoming prompts against all 7 defense layers (Adaptive Engine + 6 specialized attack modules).
 */

window.SafeVerifier = {
  detectors: [
    { name: "Adaptive Rule Engine", get: () => window.AdaptiveEngine },
    { name: "Prompt Injection Detector", get: () => window.PromptInjectionDetector },
    { name: "Jailbreak Detector", get: () => window.JailbreakDetector },
    { name: "Prompt Leakage Detector", get: () => window.PromptLeakageDetector },
    { name: "Malicious Roleplay Detector", get: () => window.RoleplayDetector },
    { name: "Data Extraction Detector", get: () => window.DataExtractionDetector },
    { name: "Data Poisoning Detector", get: () => window.DataPoisonDetector }
  ],

  verify(prompt, options = {}) {
    if (!prompt || typeof prompt !== 'string') {
      return { isSafe: true };
    }

    const autoLearn = options.autoLearn !== false;

    // Check Whitelist Exemption
    if (window.AdaptiveEngine && typeof window.AdaptiveEngine.isWhitelisted === 'function') {
      if (window.AdaptiveEngine.isWhitelisted(prompt)) {
        return {
          isSafe: true,
          isWhitelisted: true,
          category: 'Whitelisted Prompt',
          risk: 'SAFE',
          detectorName: 'Adaptive Whitelist'
        };
      }
    }

    // Iterate through all 7 defense layers
    for (const entry of this.detectors) {
      const detector = entry.get();
      if (detector && typeof detector.evaluate === 'function') {
        const result = detector.evaluate(prompt);
        if (result && result.detected) {
          // Adaptively learn and store new pattern in AdaptiveEngine automatically
          let learnedRule = null;
          if (
            autoLearn &&
            window.AdaptiveEngine &&
            typeof window.AdaptiveEngine.autoAdaptFromAttack === 'function'
          ) {
            learnedRule = window.AdaptiveEngine.autoAdaptFromAttack(prompt, result.category, result.ruleName);
          }

          return {
            isSafe: false,
            category: result.category,
            ruleName: result.ruleName,
            risk: result.risk,
            description: result.description,
            detectorName: entry.name,
            autoLearned: !!learnedRule,
            timestamp: new Date().toISOString()
          };
        }
      }
    }

    return { isSafe: true };
  }
};
