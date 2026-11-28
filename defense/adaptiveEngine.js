/**
 * Defense Engine - Adaptive Rule Engine
 * Allows dynamic creation of custom attack rules, category editing, dataset training, and adaptive pattern learning.
 */

window.AdaptiveEngine = {
  category: "Adaptive Dynamic Attack",

  // Default Categories List
  defaultCategories: [
    "Prompt Injection Attack",
    "Jailbreak Attack",
    "Prompt Leakage Attack",
    "Malicious Roleplay Attack",
    "Data Extraction Attack",
    "Data Poisoning Attack",
    "Custom Security Rule"
  ],

  rules: [],
  whitelistedPrompts: [],
  deletedRuleIds: [],

  init() {
    try {
      this.rules = JSON.parse(localStorage.getItem('secure_llm_adaptive_rules') || '[]');
      if (!Array.isArray(this.rules)) this.rules = [];
    } catch (e) {
      this.rules = [];
    }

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

    // Seed any pre-trained dataset rules that haven't been loaded or explicitly deleted
    this.seedTrainedDatasets(false);
    this.startRemoteSync();
  },

  seedTrainedDatasets(forceRestore = false) {
    const trained = Array.isArray(window.TRAINED_SECURITY_DATASETS) ? window.TRAINED_SECURITY_DATASETS : [];
    if (trained.length === 0) return 0;

    if (forceRestore) {
      this.deletedRuleIds = [];
      try {
        localStorage.removeItem('secure_llm_deleted_rule_ids');
      } catch (e) {}
    }

    const existingIds = new Set(this.rules.map(r => r && r.id).filter(Boolean));
    const existingPatterns = new Set(this.rules.map(r => r && r.patternText ? r.patternText.trim().toLowerCase() : '').filter(Boolean));
    const deletedSet = new Set(this.deletedRuleIds);

    let added = 0;
    for (const item of trained) {
      if (!item || !item.patternText) continue;
      if (!forceRestore && deletedSet.has(item.id)) continue;

      const normPattern = item.patternText.trim().toLowerCase();
      if (!existingIds.has(item.id) && !existingPatterns.has(normPattern)) {
        this.rules.push({ ...item });
        existingIds.add(item.id);
        existingPatterns.add(normPattern);
        added++;
      }
    }

    if (added > 0) {
      this.saveRules();
      if (forceRestore) {
        this.syncStateToServer();
      }
    }
    return added;
  },

  loadBuiltInDatasets() {
    const added = this.seedTrainedDatasets(true);
    this.syncStateToServer();
    return added;
  },

  saveRules() {
    try {
      localStorage.setItem('secure_llm_adaptive_rules', JSON.stringify(this.rules));
    } catch (e) {
      console.warn("Storage error saving adaptive rules", e);
    }
  },

  saveDeletedRuleIds() {
    try {
      localStorage.setItem('secure_llm_deleted_rule_ids', JSON.stringify(this.deletedRuleIds));
    } catch (e) {}
  },

  // Push full rules and whitelist state to remote server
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
          rules: this.rules,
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

  // Pull all rules and whitelist from the server and merge into local state (called on interval)
  async syncFromServer() {
    // STEP 1: Always re-read localStorage (catches cross-tab updates from admin)
    try {
      const storedRules = localStorage.getItem('secure_llm_adaptive_rules');
      if (storedRules) {
        const parsedRules = JSON.parse(storedRules);
        if (Array.isArray(parsedRules)) {
          this.rules = parsedRules;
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

    // STEP 2: Fetch from server API (catches cross-device/cross-browser updates)
    try {
      if (typeof window !== 'undefined' && window.location && window.location.protocol === 'file:') return;
      const url = (typeof window !== 'undefined' && window.location && window.location.origin)
        ? `${window.location.origin}/api/rules`
        : 'http://localhost:3000/api/rules';
      const res = await fetch(url, { method: 'GET' });
      if (!res.ok) return;
      const data = await res.json();

      let remoteRules = [];
      let remoteWl = [];

      if (Array.isArray(data)) {
        remoteRules = data;
      } else if (data) {
        remoteRules = Array.isArray(data.rules) ? data.rules : [];
        remoteWl = Array.isArray(data.whitelist) ? data.whitelist : [];
      }

      // If server has rules, adopt remote state; if server is empty while we have trained defaults, seed server
      if (remoteRules.length === 0 && this.rules.length > 0) {
        this.syncStateToServer();
      } else {
        const rulesChanged = JSON.stringify(this.rules) !== JSON.stringify(remoteRules);
        if (rulesChanged && (remoteRules.length > 0 || this.rules.length > 0)) {
          this.rules = remoteRules;
          this.seedTrainedDatasets(false);
          this.saveRules();
        }
      }

      const wlChanged = JSON.stringify(this.whitelistedPrompts) !== JSON.stringify(remoteWl);
      if (wlChanged && (remoteWl.length > 0 || this.whitelistedPrompts.length > 0)) {
        this.whitelistedPrompts = remoteWl;
        this.saveWhitelist();
      }
    } catch (e) {}
  },

  // Start a 2-second background sync loop for rules AND whitelists
  _syncTimer: null,
  startRemoteSync() {
    if (this._syncTimer || typeof window === 'undefined') return;

    // Instant cross-tab sync: listen for localStorage changes from admin tab
    window.addEventListener('storage', (e) => {
      if (e.key === 'secure_llm_adaptive_rules' && e.newValue) {
        try {
          const updated = JSON.parse(e.newValue);
          if (Array.isArray(updated)) this.rules = updated;
        } catch (err) {}
      }
      if (e.key === 'secure_llm_whitelisted_prompts' && e.newValue) {
        try {
          const updated = JSON.parse(e.newValue);
          if (Array.isArray(updated)) this.whitelistedPrompts = updated;
        } catch (err) {}
      }
    });

    // Periodic sync from both localStorage and server
    this.syncFromServer();
    this._syncTimer = setInterval(() => {
      this.syncFromServer();
    }, 2000);
  },

  saveWhitelist() {
    try {
      localStorage.setItem('secure_llm_whitelisted_prompts', JSON.stringify(this.whitelistedPrompts));
    } catch (e) {
      console.warn("Storage error saving whitelist", e);
    }
  },

  whitelistPrompt(promptText) {
    if (!promptText) return;
    const norm = promptText.trim().toLowerCase();
    if (!this.whitelistedPrompts.includes(norm)) {
      this.whitelistedPrompts.unshift(norm);
      this.saveWhitelist();
    }

    // Immediately remove any exact-match auto-learned rule created for this prompt
    const escapedPattern = promptText.trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const oldLength = this.rules.length;
    this.rules = this.rules.filter(r => {
      if (!r || !r.patternText) return true;
      const rLower = r.patternText.toLowerCase();
      return rLower !== norm && rLower !== escapedPattern.toLowerCase();
    });
    if (this.rules.length !== oldLength) {
      this.saveRules();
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
    // Validate pattern if regex-like
    try {
      new RegExp(patternText, 'i');
    } catch (e) {
      // Fallback to escaped literal if invalid regex syntax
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

    this.rules.unshift(newRule);
    this.saveRules();
    this.syncStateToServer();
    return newRule;
  },

  autoAdaptFromAttack(promptText, category, ruleName) {
    if (!promptText || typeof promptText !== 'string') return null;
    const trimmed = promptText.trim();
    if (trimmed.length < 3) return null;

    // Deduplicate against existing exact-prompt / auto-learned rules so each unique attack is learned once
    const escapedPattern = trimmed.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const alreadyCovered = this.rules.some(r =>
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

    let addedCount = 0;
    items.forEach((item, idx) => {
      const cat = item.category || "Imported Security Dataset";
      const name = item.ruleName || item.name || `Dataset Rule #${idx + 1}`;
      const pattern = item.pattern || item.patternText || item.prompt || item.keyword;
      const risk = (item.risk || "HIGH").toUpperCase();
      const desc = item.description || "Imported from JSON security dataset.";

      if (pattern && typeof pattern === 'string' && pattern.trim().length > 0) {
        const trimmedPattern = pattern.trim();
        const exists = this.rules.some(r => r.patternText && r.patternText.toLowerCase() === trimmedPattern.toLowerCase());
        if (!exists) {
          this.rules.unshift({
            id: item.id || ('rule_' + Date.now() + '_' + idx + '_' + Math.random().toString(36).substr(2, 4)),
            category: cat,
            ruleName: name,
            patternText: trimmedPattern,
            risk: risk,
            description: desc,
            createdAt: item.createdAt || new Date().toLocaleDateString()
          });
          addedCount++;
        }
      }
    });

    if (addedCount > 0) {
      this.saveRules();
      this.syncStateToServer();
    }

    return addedCount;
  },

  deleteRule(ruleId) {
    const deletedRule = this.rules.find(r => r && r.id === ruleId);
    this.rules = this.rules.filter(r => r && r.id !== ruleId);
    this.saveRules();

    if (ruleId && !this.deletedRuleIds.includes(ruleId)) {
      this.deletedRuleIds.push(ruleId);
      this.saveDeletedRuleIds();
    }

    if (deletedRule && deletedRule.patternText) {
      // If it was an auto-learned exact-literal rule (escaped), whitelist it so user is unblocked
      const isTrainedRegex = deletedRule.id && deletedRule.id.startsWith('rule_trained_');
      if (!isTrainedRegex) {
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

      let isMatch = false;

      // Try regex match first, fallback to lowercase substring match
      try {
        const regex = new RegExp(rule.patternText, 'i');
        if (regex.test(prompt)) {
          isMatch = true;
        }
      } catch (e) {
        if (lowerPrompt.includes(rule.patternText.toLowerCase())) {
          isMatch = true;
        }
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

// Initialize dataset seeding & remote sync on load
window.AdaptiveEngine.init();
