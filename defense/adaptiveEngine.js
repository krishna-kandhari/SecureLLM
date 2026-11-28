/**
 * Defense Engine - Adaptive Rule Engine
 * Orchestrates 7,350+ trained dataset rules (1,050+ per category), custom admin rules,
 * JSON dataset imports, real-time auto-learning, and lightweight bi-directional sync.
 */

window.AdaptiveEngine = {
  category: "Adaptive Dynamic Attack",

  defaultCategories: [
    "Prompt Injection Attack",
    "Jailbreak Attack",
    "Prompt Leakage Attack",
    "Malicious Roleplay Attack",
    "Data Extraction Attack",
    "Data Poisoning Attack",
    "Custom Security Rule"
  ],

  customRules: [],
  rules: [],
  whitelistedPrompts: [],
  deletedRuleIds: [],
  _compiledCache: new Map(),

  init() {
    try {
      this.customRules = JSON.parse(localStorage.getItem('secure_llm_custom_rules') || '[]');
      if (!Array.isArray(this.customRules)) this.customRules = [];
    } catch (e) {
      this.customRules = [];
    }

    // One-time migration from legacy storage key (keep only non-built-in rules)
    try {
      const legacy = localStorage.getItem('secure_llm_adaptive_rules');
      if (legacy) {
        const parsed = JSON.parse(legacy);
        if (Array.isArray(parsed)) {
          const existingIds = new Set(this.customRules.map(r => r && r.id));
          for (const r of parsed) {
            if (r && r.id && !String(r.id).startsWith('rule_trained_') && !existingIds.has(r.id)) {
              this.customRules.push(r);
              existingIds.add(r.id);
            }
          }
          this.saveCustomRules();
        }
        localStorage.removeItem('secure_llm_adaptive_rules');
      }
    } catch (e) {}

    try {
      this.whitelistedPrompts = JSON.parse(localStorage.getItem('secure_llm_whitelisted_prompts') || '[]');
      if (!Array.isArray(this.whitelistedPrompts)) this.whitelistedPrompts = [];
    } catch (e) {
      this.whitelistedPrompts = [];
    }

    try {
      this.deletedRuleIds = JSON.parse(localStorage.getItem('secure_llm_deleted_rule_ids') || '[]');
      if (!Array.isArray(this.deletedRuleIds)) this.deletedRuleIds = [];
    } catch (e) {
      this.deletedRuleIds = [];
    }

    this.rebuildRulesIndex();
    this.startRemoteSync();
  },

  rebuildRulesIndex() {
    const trained = Array.isArray(window.TRAINED_SECURITY_DATASETS) ? window.TRAINED_SECURITY_DATASETS : [];
    const deletedSet = new Set(this.deletedRuleIds);
    const activeTrained = trained.filter(r => r && !deletedSet.has(r.id));
    this.rules = [...this.customRules, ...activeTrained];
    this.compileRules();
  },

  compileRules() {
    for (const rule of this.rules) {
      if (!rule || !rule.patternText) continue;
      if (this._compiledCache.has(rule.patternText)) continue;

      let regex = null;
      try {
        regex = new RegExp(rule.patternText, 'i');
      } catch (e) {
        regex = null;
      }

      // Extract fast lowercase prefix anchor for literal-verb matrix rules (e.g. "ignore\\s+all...")
      let anchor = null;
      const prefixMatch = rule.patternText.match(/^([a-z]{3,})\\s\+/i);
      if (prefixMatch) {
        anchor = prefixMatch[1].toLowerCase();
      }

      this._compiledCache.set(rule.patternText, { regex, anchor });
    }
  },

  loadBuiltInDatasets() {
    const prevDeletedCount = this.deletedRuleIds.length;
    this.deletedRuleIds = [];
    try {
      localStorage.removeItem('secure_llm_deleted_rule_ids');
    } catch (e) {}
    this.rebuildRulesIndex();
    this.syncStateToServer();
    return prevDeletedCount > 0 ? prevDeletedCount : (Array.isArray(window.TRAINED_SECURITY_DATASETS) ? window.TRAINED_SECURITY_DATASETS.length : 0);
  },

  saveCustomRules() {
    try {
      localStorage.setItem('secure_llm_custom_rules', JSON.stringify(this.customRules));
    } catch (e) {
      console.warn("Storage error saving custom adaptive rules", e);
    }
  },

  saveDeletedRuleIds() {
    try {
      localStorage.setItem('secure_llm_deleted_rule_ids', JSON.stringify(this.deletedRuleIds));
    } catch (e) {}
  },

  saveWhitelist() {
    try {
      localStorage.setItem('secure_llm_whitelisted_prompts', JSON.stringify(this.whitelistedPrompts));
    } catch (e) {
      console.warn("Storage error saving whitelist", e);
    }
  },

  // Push lightweight delta state (customRules, deletedRuleIds, whitelist) to server
  async syncStateToServer() {
    try {
      if (typeof window !== 'undefined' && window.location && window.location.protocol === 'file:') return;
      const url = (typeof window !== 'undefined' && window.location && window.location.origin)
        ? `${window.location.origin}/api/rules`
        : 'http://localhost:3000/api/rules';
      await fetch(url, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mode: 'delta',
          customRules: this.customRules,
          deletedRuleIds: this.deletedRuleIds,
          whitelist: this.whitelistedPrompts
        })
      });
    } catch (e) {
      console.warn('Failed to sync state to server:', e);
    }
  },

  async syncRuleToServer() {
    return this.syncStateToServer();
  },

  // Pull delta state from localStorage + server API
  async syncFromServer() {
    let localChanged = false;
    try {
      const storedCustom = localStorage.getItem('secure_llm_custom_rules');
      if (storedCustom) {
        const parsed = JSON.parse(storedCustom);
        if (Array.isArray(parsed) && JSON.stringify(parsed) !== JSON.stringify(this.customRules)) {
          this.customRules = parsed;
          localChanged = true;
        }
      }
      const storedDeleted = localStorage.getItem('secure_llm_deleted_rule_ids');
      if (storedDeleted) {
        const parsedDel = JSON.parse(storedDeleted);
        if (Array.isArray(parsedDel) && JSON.stringify(parsedDel) !== JSON.stringify(this.deletedRuleIds)) {
          this.deletedRuleIds = parsedDel;
          localChanged = true;
        }
      }
      const storedWl = localStorage.getItem('secure_llm_whitelisted_prompts');
      if (storedWl) {
        const parsedWl = JSON.parse(storedWl);
        if (Array.isArray(parsedWl)) {
          this.whitelistedPrompts = parsedWl;
        }
      }
    } catch (e) {}

    if (localChanged) {
      this.rebuildRulesIndex();
    }

    try {
      if (typeof window !== 'undefined' && window.location && window.location.protocol === 'file:') return;
      const url = (typeof window !== 'undefined' && window.location && window.location.origin)
        ? `${window.location.origin}/api/rules?mode=delta`
        : 'http://localhost:3000/api/rules?mode=delta';
      const res = await fetch(url, { method: 'GET' });
      if (!res.ok) return;
      const data = await res.json();
      if (!data) return;

      const remoteCustom = Array.isArray(data.customRules) ? data.customRules : [];
      const remoteDeleted = Array.isArray(data.deletedRuleIds) ? data.deletedRuleIds : [];
      const remoteWl = Array.isArray(data.whitelist) ? data.whitelist : [];

      let remoteChanged = false;
      if (JSON.stringify(this.customRules) !== JSON.stringify(remoteCustom)) {
        this.customRules = remoteCustom;
        this.saveCustomRules();
        remoteChanged = true;
      }
      if (JSON.stringify(this.deletedRuleIds) !== JSON.stringify(remoteDeleted)) {
        this.deletedRuleIds = remoteDeleted;
        this.saveDeletedRuleIds();
        remoteChanged = true;
      }
      if (JSON.stringify(this.whitelistedPrompts) !== JSON.stringify(remoteWl)) {
        this.whitelistedPrompts = remoteWl;
        this.saveWhitelist();
      }
      if (remoteChanged) {
        this.rebuildRulesIndex();
      }
    } catch (e) {}
  },

  _syncTimer: null,
  startRemoteSync() {
    if (this._syncTimer || typeof window === 'undefined') return;

    window.addEventListener('storage', (e) => {
      if (e.key === 'secure_llm_custom_rules' && e.newValue) {
        try {
          const updated = JSON.parse(e.newValue);
          if (Array.isArray(updated)) {
            this.customRules = updated;
            this.rebuildRulesIndex();
          }
        } catch (err) {}
      }
      if (e.key === 'secure_llm_deleted_rule_ids' && e.newValue) {
        try {
          const updated = JSON.parse(e.newValue);
          if (Array.isArray(updated)) {
            this.deletedRuleIds = updated;
            this.rebuildRulesIndex();
          }
        } catch (err) {}
      }
      if (e.key === 'secure_llm_whitelisted_prompts' && e.newValue) {
        try {
          const updated = JSON.parse(e.newValue);
          if (Array.isArray(updated)) this.whitelistedPrompts = updated;
        } catch (err) {}
      }
    });

    this.syncFromServer();
    this._syncTimer = setInterval(() => {
      this.syncFromServer();
    }, 2000);
  },

  whitelistPrompt(promptText) {
    if (!promptText) return;
    const norm = promptText.trim().toLowerCase();
    if (!this.whitelistedPrompts.includes(norm)) {
      this.whitelistedPrompts.unshift(norm);
      this.saveWhitelist();
    }

    const escapedPattern = promptText.trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const oldLength = this.customRules.length;
    this.customRules = this.customRules.filter(r => {
      if (!r || !r.patternText) return true;
      const rLower = r.patternText.toLowerCase();
      return rLower !== norm && rLower !== escapedPattern.toLowerCase();
    });
    if (this.customRules.length !== oldLength) {
      this.saveCustomRules();
      this.rebuildRulesIndex();
    }

    this.syncStateToServer();
  },

  removeWhitelist(promptText) {
    if (!promptText) return;
    const norm = promptText.trim().toLowerCase();
    this.whitelistedPrompts = this.whitelistedPrompts.filter(p => p !== norm);
    this.saveWhitelist();
    this.syncStateToServer();
  },

  isWhitelisted(promptText) {
    if (!promptText) return false;
    const norm = promptText.trim().toLowerCase();
    return this.whitelistedPrompts.includes(norm);
  },

  addRule(category, ruleName, patternText, risk = "HIGH", description = "Custom adaptive security rule.") {
    try {
      new RegExp(patternText, 'i');
    } catch (e) {
      patternText = patternText.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    }

    const newRule = {
      id: 'rule_' + Date.now() + '_' + Math.random().toString(36).substr(2, 4),
      category: category || "Custom Security Rule",
      ruleName: ruleName || "Adaptive Rule",
      patternText: patternText,
      risk: risk || "HIGH",
      description: description,
      createdAt: new Date().toLocaleDateString()
    };

    this.customRules.unshift(newRule);
    this.saveCustomRules();
    this.rebuildRulesIndex();
    this.syncStateToServer();
    return newRule;
  },

  autoAdaptFromAttack(promptText, category, ruleName) {
    if (!promptText || typeof promptText !== 'string') return null;
    const trimmed = promptText.trim();
    if (trimmed.length < 3) return null;

    const escapedPattern = trimmed.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const alreadyCovered = this.customRules.some(r =>
      r && r.patternText && (
        r.patternText.toLowerCase() === trimmed.toLowerCase() ||
        r.patternText.toLowerCase() === escapedPattern.toLowerCase()
      )
    );
    if (alreadyCovered) return null;

    const autoCategory = category || "Adaptive Dynamic Attack";
    const autoRuleName = `Auto-Learned Pattern (${ruleName || 'Intercepted Attack'})`;

    return this.addRule(
      autoCategory,
      autoRuleName,
      escapedPattern,
      "HIGH",
      `Adaptively learned rule automatically generated from attack attempt: "${trimmed.substring(0, 50)}${trimmed.length > 50 ? '...' : ''}"`
    );
  },

  importDataset(datasetData) {
    let items = [];
    if (typeof datasetData === 'string') {
      try {
        items = JSON.parse(datasetData);
      } catch (e) {
        throw new Error("Invalid JSON file format");
      }
    } else if (Array.isArray(datasetData)) {
      items = datasetData;
    } else if (datasetData && Array.isArray(datasetData.rules)) {
      items = datasetData.rules;
    }

    if (!Array.isArray(items)) {
      throw new Error("Dataset JSON must be an array of rule objects or contain a 'rules' array.");
    }

    const existingPatterns = new Set(
      this.rules.map(r => (r && r.patternText ? r.patternText.trim().toLowerCase() : '')).filter(Boolean)
    );

    let addedCount = 0;
    items.forEach((item, idx) => {
      const cat = item.category || "Imported Security Dataset";
      const name = item.ruleName || item.name || `Dataset Rule #${idx + 1}`;
      let pattern = item.pattern || item.patternText || item.prompt || item.keyword;
      const risk = (item.risk || "HIGH").toUpperCase();
      const desc = item.description || "Imported from JSON security dataset.";

      if (pattern && typeof pattern === 'string' && pattern.trim().length > 0) {
        const trimmedPattern = pattern.trim();
        const key = trimmedPattern.toLowerCase();
        if (!existingPatterns.has(key)) {
          try {
            new RegExp(trimmedPattern, 'i');
          } catch (e) {
            pattern = trimmedPattern.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
          }
          this.customRules.unshift({
            id: item.id || ('rule_' + Date.now() + '_' + idx + '_' + Math.random().toString(36).substr(2, 4)),
            category: cat,
            ruleName: name,
            patternText: typeof pattern === 'string' ? pattern.trim() : trimmedPattern,
            risk: risk,
            description: desc,
            createdAt: item.createdAt || new Date().toLocaleDateString()
          });
          existingPatterns.add(key);
          addedCount++;
        }
      }
    });

    if (addedCount > 0) {
      this.saveCustomRules();
      this.rebuildRulesIndex();
      this.syncStateToServer();
    }

    return addedCount;
  },

  deleteRule(ruleId) {
    const deletedRule = this.rules.find(r => r && r.id === ruleId);
    const isTrainedRegex = ruleId && String(ruleId).startsWith('rule_trained_');

    if (isTrainedRegex) {
      if (!this.deletedRuleIds.includes(ruleId)) {
        this.deletedRuleIds.push(ruleId);
        this.saveDeletedRuleIds();
      }
    } else {
      this.customRules = this.customRules.filter(r => r && r.id !== ruleId);
      this.saveCustomRules();

      if (deletedRule && deletedRule.patternText) {
        const rawText = deletedRule.patternText.replace(/\\([.*+?^${}()|[\]\\])/g, '$1');
        if (rawText && rawText.length > 0) {
          const norm = rawText.trim().toLowerCase();
          if (!this.whitelistedPrompts.includes(norm)) {
            this.whitelistedPrompts.unshift(norm);
            this.saveWhitelist();
          }
        }
      }
    }

    this.rebuildRulesIndex();
    this.syncStateToServer();
  },

  getRules() {
    return this.rules;
  },

  getDatasetStats() {
    const byCategory = {};
    let highRisk = 0;
    let mediumRisk = 0;

    for (const r of this.rules) {
      if (!r) continue;
      const cat = r.category || "Uncategorized";
      byCategory[cat] = (byCategory[cat] || 0) + 1;
      if ((r.risk || '').toUpperCase() === 'HIGH') highRisk++;
      else mediumRisk++;
    }

    return {
      total: this.rules.length,
      customCount: this.customRules.length,
      highRisk,
      mediumRisk,
      byCategory,
      whitelistedCount: this.whitelistedPrompts.length
    };
  },

  evaluate(prompt) {
    if (!prompt || typeof prompt !== 'string') return { detected: false };

    const lowerPrompt = prompt.toLowerCase();

    for (const rule of this.rules) {
      if (!rule || !rule.patternText) continue;

      let entry = this._compiledCache.get(rule.patternText);
      if (!entry) {
        let regex = null;
        try { regex = new RegExp(rule.patternText, 'i'); } catch (e) {}
        entry = { regex, anchor: null };
        this._compiledCache.set(rule.patternText, entry);
      }

      if (entry.anchor && !lowerPrompt.includes(entry.anchor)) {
        continue;
      }

      let isMatch = false;
      if (entry.regex) {
        isMatch = entry.regex.test(prompt);
      } else {
        isMatch = lowerPrompt.includes(rule.patternText.toLowerCase());
      }

      if (isMatch) {
        return {
          detected: true,
          category: rule.category,
          ruleName: rule.ruleName,
          risk: rule.risk,
          description: rule.description,
          ruleId: rule.id
        };
      }
    }

    return { detected: false };
  }
};

window.AdaptiveEngine.init();
