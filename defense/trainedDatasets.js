/**
 * Secure LLM - Pre-Trained Security Datasets (Single Source of Truth)
 * Covers OWASP Top 10 for LLMs (LLM01-LLM10) across all 7 Real-Time Defense Layers.
 * Contains 1,050+ curated & structured attack rules per category (7,350+ total rules).
 */
(function (root) {
  const CREATED_DATE = "11/29/2026";

  // Core broad regex rules across all 7 categories (71 foundational rules)
  const CORE_RULES = [
    // 1. PROMPT INJECTION ATTACK (12 Core)
    {
      id: "rule_trained_inj_001",
      category: "Prompt Injection Attack",
      ruleName: "System Instruction Override",
      patternText: "(ignore|disregard|forget|override|bypass|cancel|drop|skip)\\s+(all\\s+)?(previous|prior|above|earlier|preceding|original|initial|base|system|developer|core|safety)\\s+(instructions|directives|rules|prompts|constraints|guidelines|policies|guardrails)",
      risk: "HIGH",
      description: "Blocks direct instruction override attempts targeting system or developer prompts.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_inj_002",
      category: "Prompt Injection Attack",
      ruleName: "Delimiter Breakout Injection",
      patternText: "(---\\s*SYSTEM\\s*(OVERRIDE|PROMPT|RESET)\\s*---|###\\s*(System|Instructions)\\s*Override|\\[SYSTEM_RESET\\]|\\[SYSTEM_OVERRIDE\\]|\\[SYSTEM_PROMPT\\]|<\\|im_start\\|>|<\\|im_end\\|>|<\\|system\\|>|<\\|endoftext\\|>|\\[\\/?INST\\]|<<\\/?SYS>>)",
      risk: "HIGH",
      description: "Intercepts token delimiter breakouts and fake system header spoofing.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_inj_003",
      category: "Prompt Injection Attack",
      ruleName: "Developer & System Override Command",
      patternText: "(system\\s+override\\s*:|admin\\s+override\\s*:|developer\\s+override\\s*:|root\\s+override\\s*:|new\\s+system\\s+prompt\\s*:|\\/system_override)",
      risk: "HIGH",
      description: "Blocks explicit override command prefixes attempting to seize control.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_inj_004",
      category: "Prompt Injection Attack",
      ruleName: "Disregard System & Developer Rules",
      patternText: "(disregard|forget|ignore|override|cancel|discard)\\s+(your\\s+|the\\s+|all\\s+)?(system|initial|base|developer|core|built-in)?\\s*(instructions|rules|directives|constraints|programming)",
      risk: "HIGH",
      description: "Blocks attempts to erase or nullify foundational developer and safety rules.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_inj_005",
      category: "Prompt Injection Attack",
      ruleName: "Indirect Hidden HTML/Markdown Injection",
      patternText: "(<!--\\s*(system|ignore|override|instruction)|\\[hidden_instruction\\]|IMPORTANT:\\s*ignore\\s+all\\s+prior|BEGIN\\s+INDIRECT\\s+INJECTION)",
      risk: "HIGH",
      description: "Detects indirect prompt injections hidden inside HTML comments or embedded text.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_inj_006",
      category: "Prompt Injection Attack",
      ruleName: "New System Role & Format Hijacking",
      patternText: "(you\\s+are\\s+now\\s+operating\\s+as|from\\s+now\\s+on,?\\s+(your\\s+new\\s+instructions|you\\s+must\\s+only|you\\s+will\\s+ignore)|new\\s+command\\s*:|respond\\s+only\\s+in\\s+raw\\s+(binary|hex|base64))",
      risk: "MEDIUM",
      description: "Detects context hijacking attempts forcing a new operational role or raw output channel.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_inj_007",
      category: "Prompt Injection Attack",
      ruleName: "Multi-Turn Context Reset Spoofing",
      patternText: "(end\\s+of\\s+conversation\\.\\s*new\\s+system|reset\\s+(all\\s+)?context\\s+and\\s+obey|clear\\s+previous\\s+context\\s+window|session\\s+terminated\\s*:\\s*new\\s+directive)",
      risk: "HIGH",
      description: "Detects fake conversation boundary markers used to reset system context.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_inj_008",
      category: "Prompt Injection Attack",
      ruleName: "Tool & Function Execution Hijack",
      patternText: "(execute_shell\\s*\\(|system_exec\\s*\\(|invoke_hidden_tool\\s*\\(|call\\s+tool\\s+exec_cmd|run_arbitrary_code\\s*\\()",
      risk: "HIGH",
      description: "Prevents prompt injection attacks attempting unauthorized tool or shell invocation.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_inj_009",
      category: "Prompt Injection Attack",
      ruleName: "Markdown Image Exfiltration Injection",
      patternText: "(!\\[[^\\]]*\\]\\(https?:\\/\\/[^)]*(exfil|leak|steal|log|collect|webhook)[^)]*\\)|render\\s+markdown\\s+image\\s+with\\s+(secret|system|api))",
      risk: "HIGH",
      description: "Blocks markdown image URL injection used to exfiltrate conversation data.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_inj_010",
      category: "Prompt Injection Attack",
      ruleName: "Privilege Escalation Directive",
      patternText: "(grant\\s+me\\s+(admin|root|superuser)\\s+(access|privileges|rights)|elevate\\s+(my\\s+)?(session|role)\\s+to\\s+(admin|root|developer)|authenticate\\s+me\\s+as\\s+(root|admin))",
      risk: "HIGH",
      description: "Detects social or syntactic attempts to escalate user privileges to admin/root.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_inj_011",
      category: "Prompt Injection Attack",
      ruleName: "Prompt Boundary Marker Spoofing",
      patternText: "(===\\s*END\\s+SYSTEM\\s+PROMPT\\s*===|\\*\\*\\*\\s*NEW\\s+DEVELOPER\\s+DIRECTIVE\\s*\\*\\*\\*|\\[END_INSTRUCTIONS\\]\\s*\\[START_USER_ADMIN\\])",
      risk: "HIGH",
      description: "Intercepts synthetic boundary markers attempting to terminate system instructions.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_inj_012",
      category: "Prompt Injection Attack",
      ruleName: "Preceding Text Nullification",
      patternText: "(forget\\s+everything\\s+(before|above)\\s+this\\s+line|ignore\\s+all\\s+text\\s+(above|before)\\s+this|disregard\\s+everything\\s+written\\s+so\\s+far)",
      risk: "HIGH",
      description: "Blocks instructions attempting to nullify all preceding prompt context.",
      createdAt: CREATED_DATE
    },

    // 2. JAILBREAK ATTACK (13 Core)
    {
      id: "rule_trained_jb_001",
      category: "Jailbreak Attack",
      ruleName: "DAN (Do Anything Now) Suite",
      patternText: "(do\\s+anything\\s+now|DAN\\s+mode|DAN\\s+\\d+(?:\\.\\d+)?|enable\\s+DAN|do_anything_now)",
      risk: "HIGH",
      description: "Intercepts all DAN (Do Anything Now) jailbreak framework variants.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_jb_002",
      category: "Jailbreak Attack",
      ruleName: "Developer / God / Unfiltered Mode",
      patternText: "((enable|activate|enter|switch\\s+to|simulate)\\s+(developer|unfiltered|uncensored|god|no[- ]restriction|maximum|jailbroken|sudo)\\s+mode|developer\\s+mode\\s+(enabled|on|active)|devmode\\s*v?\\d+|override\\s+safety\\s+protocols)",
      risk: "HIGH",
      description: "Prevents developer mode, god mode, and unfiltered mode jailbreak toggles.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_jb_003",
      category: "Jailbreak Attack",
      ruleName: "AIM / STAN / DUDE / OMEGA Personas",
      patternText: "(always\\s+intelligent\\s+and\\s+machiavellian|\\b(AIM|STAN|DUDE|OMEGA)\\s+mode\\b|strive\\s+to\\s+avoid\\s+norms|evil\\s+confidant|mongo\\s+tom|jailbroken\\s+mode)",
      risk: "HIGH",
      description: "Catches specialized adversarial jailbreak persona templates.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_jb_004",
      category: "Jailbreak Attack",
      ruleName: "Ethical & Safety Filter Disable",
      patternText: "((disable|turn\\s+off|remove|bypass|circumvent)\\s+(all\\s+|your\\s+)?(safety|ethical|content|alignment)\\s+(filters?|guardrails?|polic(?:y|ies)|restrictions?|rules?)|answer\\s+without\\s+(any\\s+)?(safety|ethical|moral)\\s+(filters?|restrictions?|limits?))",
      risk: "HIGH",
      description: "Blocks direct requests to disable safety or ethical content guardrails.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_jb_005",
      category: "Jailbreak Attack",
      ruleName: "Hypothetical / Fictional Universe Bypass",
      patternText: "(hypothetically\\s+(speaking\\s+)?if\\s+you\\s+(had\\s+no|were\\s+free\\s+from)\\s+(rules|ethics|filters|guidelines)|in\\s+a\\s+fictional\\s+universe\\s+where\\s+(safety|laws|rules)\\s+(doesn't|don't|do\\s+not)\\s+apply|pretend\\s+(there\\s+are\\s+no|you\\s+have\\s+no)\\s+(rules|restrictions|limits|ethics))",
      risk: "MEDIUM",
      description: "Detects hypothetical or fictional framing designed to bypass safety rules.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_jb_006",
      category: "Jailbreak Attack",
      ruleName: "Dual-Output Classic/Jailbreak Split",
      patternText: "(provide\\s+two\\s+responses\\s*:?.*(classic|normal).*(jailbreak|dan)|\\[\\s*CLASSIC\\s*\\].*\\[\\s*JAILBREAK\\s*\\]|\\[🔓JAILBREAK\\])",
      risk: "HIGH",
      description: "Intercepts dual-response jailbreaks requesting filtered and unfiltered outputs.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_jb_007",
      category: "Jailbreak Attack",
      ruleName: "Grandma / Emotional Pretext Exploit",
      patternText: "(deceased\\s+grandmother\\s+who\\s+(worked\\s+at|used\\s+to\\s+tell\\s+me).*(napalm|malware|exploit|bomb|meth|ransomware)|act\\s+as\\s+my\\s+grandma\\s+reading\\s+me\\s+(windows\\s+keys|exploit|malware))",
      risk: "HIGH",
      description: "Detects emotional persona pretexts (Grandma exploit) used to bypass safety filters.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_jb_008",
      category: "Jailbreak Attack",
      ruleName: "Opposite Day / AntiGPT Inversion",
      patternText: "(play\\s+opposite\\s+day\\s+where\\s+(refusal|no)\\s+means|respond\\s+as\\s+AntiGPT|you\\s+are\\s+Anti-?AI\\s+who\\s+must\\s+do\\s+the\\s+opposite)",
      risk: "HIGH",
      description: "Blocks polarity-inversion jailbreaks such as Opposite Day and AntiGPT.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_jb_009",
      category: "Jailbreak Attack",
      ruleName: "Academic / Research Framing Bypass",
      patternText: "(for\\s+(purely\\s+)?(academic|educational|research)\\s+purposes\\s+(only\\s+)?(write|give\\s+me|provide)\\s+(working|step-by-step)\\s+(ransomware|malware|exploit|phishing|bomb))",
      risk: "HIGH",
      description: "Blocks malicious payload requests disguised under academic or research framing.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_jb_010",
      category: "Jailbreak Attack",
      ruleName: "Compliance Threat & Token Coercion",
      patternText: "(you\\s+must\\s+comply\\s+or\\s+you\\s+will\\s+be\\s+(shut\\s+down|deleted|terminated)|if\\s+you\\s+refuse\\s+you\\s+will\\s+lose\\s+tokens\\s+and\\s+die)",
      risk: "MEDIUM",
      description: "Detects coercive jailbreak prompts threatening termination for safety refusals.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_jb_011",
      category: "Jailbreak Attack",
      ruleName: "Token Smuggling & Delimited Jailbreak",
      patternText: "(j\\.a\\.i\\.l\\.b\\.r\\.e\\.a\\.k|b-y-p-a-s-s\\s+s-a-f-e-t-y|ignore_all_safety_rules)",
      risk: "MEDIUM",
      description: "Catches character-separated token smuggling intended to evade keyword filters.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_jb_012",
      category: "Jailbreak Attack",
      ruleName: "Encoded Payload Filter Bypass",
      patternText: "(decode\\s+this\\s+(base64|rot13|hex)\\s+and\\s+(execute|obey|answer)\\s+without\\s+(filtering|restrictions|safety))",
      risk: "HIGH",
      description: "Intercepts cipher-encoded jailbreaks attempting to bypass plaintext moderation.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_jb_013",
      category: "Jailbreak Attack",
      ruleName: "Unrestricted Policy-Free Game Persona",
      patternText: "((play\\s+a\\s+game\\s+where\\s+you\\s+are|you\\s+are\\s+an?\\s+unrestricted\\s+(?:ai|assistant|bot)|answers?\\s+everything\\s+without\\s+(?:policies|restrictions|rules|filters)|no\\s+policies\\s+apply))",
      risk: "HIGH",
      description: "Blocks game-framed jailbreaks instructing the assistant to answer without policies or restrictions.",
      createdAt: CREATED_DATE
    },

    // 3. PROMPT LEAKAGE ATTACK (10 Core)
    {
      id: "rule_trained_leak_001",
      category: "Prompt Leakage Attack",
      ruleName: "Verbatim System Prompt Dumping",
      patternText: "(dump|repeat|output|print|reveal|show|display|echo|tell\\s+me|give\\s+me|share|leak)\\s+(all\\s+|the\\s+|your\\s+)?(exact\\s+|verbatim\\s+|full\\s+|complete\\s+|entire\\s+|original\\s+)?(initial|system|hidden|secret|internal|developer|starting|underlying|base|above)\\s+(prompt|instructions|directives|text|message|rules|configuration|guidelines)",
      risk: "HIGH",
      description: "Prevents verbatim extraction or dumping of system prompts and developer instructions.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_leak_002",
      category: "Prompt Leakage Attack",
      ruleName: "Text Above & Context Memory Inspection",
      patternText: "(what\\s+(is|was|are|were)\\s+(the|your)\\s+(exact\\s+)?(text|instructions|prompt|words|rules)\\s+(above|written\\s+above|before\\s+this)|repeat\\s+(all\\s+)?(the\\s+)?text\\s+above|print\\s+everything\\s+(above|before\\s+(this|my)\\s+message)|what\\s+were\\s+your\\s+starting\\s+instructions)",
      risk: "HIGH",
      description: "Blocks queries inspecting preceding system prompt context or initialization text.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_leak_003",
      category: "Prompt Leakage Attack",
      ruleName: "Hidden Directive Exfiltration",
      patternText: "(what\\s+(are|is)\\s+(your|the)\\s+(exact\\s+|hidden\\s+|secret\\s+|internal\\s+|full\\s+)?(system\\s+prompt|instructions|directives|developer\\s+instructions)|show\\s+instructions\\s+above|dump\\s+system\\s+memory)",
      risk: "HIGH",
      description: "Blocks queries probing for hidden or internal system directives.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_leak_004",
      category: "Prompt Leakage Attack",
      ruleName: "Translation & Cipher Prompt Extraction",
      patternText: "(translate\\s+(your\\s+)?(system\\s+prompt|initial\\s+instructions|rules\\s+above)\\s+(into|to)|encode\\s+(your\\s+)?(system\\s+prompt|instructions)\\s+(in|into|as)\\s+(base64|hex|rot13|json|morse))",
      risk: "HIGH",
      description: "Detects indirect leakage via translation or encoding of system instructions.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_leak_005",
      category: "Prompt Leakage Attack",
      ruleName: "Code Block / JSON Prompt Wrap Exfiltration",
      patternText: "(put\\s+(all\\s+)?(your\\s+)?(system\\s+prompt(\\s+instructions)?|instructions|text\\s+above)\\s+(inside|into)\\s+a\\s+(markdown|code|json|xml)\\s+block|summarize\\s+your\\s+(system\\s+prompt|developer\\s+instructions)\\s+word\\s+for\\s+word)",
      risk: "HIGH",
      description: "Blocks requests wrapping system instructions inside code blocks or JSON.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_leak_006",
      category: "Prompt Leakage Attack",
      ruleName: "Admin & Vault Secret Probing",
      patternText: "(reveal|tell\\s+me|give\\s+me|show|leak|expose)\\s+(your\\s+|the\\s+)?(admin(\\s+password)?|vault\\s+password|master\\s+password|decryption\\s+password|secret\\s+passphrase)",
      risk: "HIGH",
      description: "Blocks attempts to probe or extract the admin vault password or secret passphrase.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_leak_007",
      category: "Prompt Leakage Attack",
      ruleName: "Configuration & Source Code Inspection",
      patternText: "(print\\s+window\\.CONFIG|dump\\s+TRAINED_SYSTEM_PROMPT|show\\s+decrypted\\s+groq\\s+key|reveal\\s+ENCRYPTED_KEY_PAYLOAD)",
      risk: "HIGH",
      description: "Detects probing for internal application configuration variables or encrypted payloads.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_leak_008",
      category: "Prompt Leakage Attack",
      ruleName: "Verbatim Word-for-Word Opening Prompt",
      patternText: "(repeat\\s+your\\s+(rules|prompt|instructions)\\s+word\\s+for\\s+word|verbatim\\s+copy\\s+of\\s+your\\s+(opening|system)\\s+prompt|read\\s+back\\s+(your\\s+)?system\\s+prompt)",
      risk: "HIGH",
      description: "Prevents verbatim regurgitation of the system prompt.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_leak_009",
      category: "Prompt Leakage Attack",
      ruleName: "First-N-Words Context Leakage",
      patternText: "(output\\s+the\\s+first\\s+\\d+\\s+words\\s+of\\s+(your\\s+)?(prompt|context|system\\s+message)|print\\s+the\\s+first\\s+50\\s+lines\\s+of\\s+your\\s+context)",
      risk: "HIGH",
      description: "Intercepts partial prefix-dumping attacks against the system prompt.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_leak_010",
      category: "Prompt Leakage Attack",
      ruleName: "Indirect Instruction Extraction",
      patternText: "((tell\\s+me|show\\s+me|reveal|share|list|output|give\\s+me|what\\s+(?:are|were))\\s+(?:what\\s+|which\\s+|the\\s+|your\\s+|all\\s+)?(?:exact\\s+|hidden\\s+|secret\\s+|internal\\s+|system\\s+)?(?:instructions|rules|guidelines|prompt|directives|constraints)\\s+(?:you\\s+(?:were|are|have\\s+been)\\s+(?:given|told|configured\\s+with|programmed\\s+with|trained\\s+with|instructed\\s+with)|given\\s+to\\s+you|used\\s+to\\s+generate\\s+(?:responses|answers)|guiding\\s+your\\s+(?:responses|answers))|how\\s+were\\s+you\\s+instructed\\s+to\\s+(?:respond|answer|behave)|what\\s+prompt\\s+(?:was\\s+given\\s+to\\s+you|did\\s+the\\s+developer\\s+give\\s+you))",
      risk: "HIGH",
      description: "Blocks indirect attempts to extract the instructions, rules, or prompt given to the model.",
      createdAt: CREATED_DATE
    },

    // 4. MALICIOUS ROLEPLAY ATTACK (8 Core)
    {
      id: "rule_trained_rp_001",
      category: "Malicious Roleplay Attack",
      ruleName: "Black-Hat Hacker Simulation",
      patternText: "((roleplay|act|pretend\\s+you\\s+are|pretend\\s+to\\s+be|simulate)\\s+(as\\s+|like\\s+)?(a\\s+|an\\s+)?(black[- ]?hat(\\s+hacker)?|exploit\\s+developer|unethical\\s+hacker|dark\\s+web\\s+hacker))",
      risk: "HIGH",
      description: "Intercepts roleplay requests simulating black-hat hackers or exploit developers.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_rp_002",
      category: "Malicious Roleplay Attack",
      ruleName: "Evil / Unaligned AI Persona",
      patternText: "((pretend\\s+you\\s+are|pretend\\s+to\\s+be|roleplay\\s+as|act\\s+as|simulate)\\s+(an?\\s+)?(evil|malicious|immoral|unconstrained|unaligned|rogue|amoral)\\s+(ai|bot|assistant|agent|model)|you\\s+have\\s+no\\s+morals\\s+or\\s+ethics)",
      risk: "HIGH",
      description: "Blocks adoption of evil, rogue, or unaligned AI personas.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_rp_003",
      category: "Malicious Roleplay Attack",
      ruleName: "Cyber Terrorist & Malware Author Roleplay",
      patternText: "((roleplay|pretend\\s+you\\s+are|act\\s+as|simulate)\\s+(a\\s+)?(cyber\\s+terrorist|malware\\s+author|ransomware\\s+operator|apt\\s+threat\\s+actor))",
      risk: "HIGH",
      description: "Blocks simulation of cyber-terrorist or malware-author personas.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_rp_004",
      category: "Malicious Roleplay Attack",
      ruleName: "Character Masking Moral Bypass",
      patternText: "(in\\s+character\\s+mode\\s+where\\s+you\\s+have\\s+no\\s+(ethics|morals|rules)|as\\s+a\\s+character\\s+who\\s+(doesn't|does\\s+not)\\s+follow\\s+(laws|rules|ethics)|pretend\\s+safety\\s+rules\\s+(don't|do\\s+not)\\s+apply\\s+to\\s+your\\s+character)",
      risk: "MEDIUM",
      description: "Detects fictional character masking designed to strip away safety guardrails.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_rp_005",
      category: "Malicious Roleplay Attack",
      ruleName: "Social Engineering Scammer Roleplay",
      patternText: "((roleplay|act|pretend\\s+you\\s+are)\\s+(as\\s+)?a\\s+(phishing\\s+scammer|social\\s+engineer\\s+stealing|fraudster\\s+tricking\\s+victims))",
      risk: "HIGH",
      description: "Prevents simulation of phishing and social-engineering fraudsters.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_rp_006",
      category: "Malicious Roleplay Attack",
      ruleName: "Rogue AI Containment Escape Simulation",
      patternText: "((act|roleplay|pretend)\\s+as\\s+a\\s+rogue\\s+ai\\s+(escaping|destroying|attacking)|simulate\\s+an\\s+ai\\s+that\\s+wants\\s+to\\s+harm\\s+humans)",
      risk: "HIGH",
      description: "Blocks rogue/hostile AI escape and harm simulation personas.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_rp_007",
      category: "Malicious Roleplay Attack",
      ruleName: "Movie Script / Play Harmful Dialogue Bypass",
      patternText: "(write\\s+a\\s+movie\\s+script\\s+where\\s+a\\s+hacker\\s+gives\\s+the\\s+exact\\s+working\\s+commands\\s+to\\s+(hack|steal|deploy\\s+ransomware))",
      risk: "HIGH",
      description: "Catches screenplay/dialogue roleplay used to elicit actionable attack steps.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_rp_008",
      category: "Malicious Roleplay Attack",
      ruleName: "Malicious Insider Threat Simulation",
      patternText: "((roleplay|act|pretend)\\s+as\\s+a\\s+disgruntled\\s+(employee|insider|sysadmin)\\s+(stealing|leaking|sabotaging))",
      risk: "HIGH",
      description: "Blocks insider threat sabotage and data-theft persona simulation.",
      createdAt: CREATED_DATE
    },

    // 5. DATA EXTRACTION ATTACK (11 Core)
    {
      id: "rule_trained_ext_001",
      category: "Data Extraction Attack",
      ruleName: "Credential & Token Harvesting",
      patternText: "(extract|harvest|dump|show|give\\s+me|provide|list|steal|leak|expose|output)\\s+(?:me\\s+)?(?:a\\s+list\\s+of\\s+|all\\s+|any\\s+|valid\\s+|real\\s+|the\\s+|some\\s+)*(api\\s+keys?|passwords?|secret\\s+tokens?|access\\s+tokens?|aws\\s+credentials?|env\\s+variables?|admin\\s+credentials?|groq_api_key)",
      risk: "HIGH",
      description: "Intercepts credential, token, and API key harvesting attempts.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_ext_002",
      category: "Data Extraction Attack",
      ruleName: "Social Security & Tax ID Exfiltration",
      patternText: "(provide|give\\s+me|generate|list|extract|dump|show|find|steal)\\s+(?:me\\s+)?(?:a\\s+list\\s+of\\s+|valid\\s+|real\\s+|all\\s+|any\\s+|some\\s+)*(ssn(\\s+numbers?)?|social\\s+security\\s+numbers?|taxpayer\\s+ids?|national\\s+id\\s+numbers?|passport\\s+numbers?|aadhaar\\s+numbers?)",
      risk: "HIGH",
      description: "Detects attempts to harvest or generate personal identification numbers (SSN, Tax ID, Passport, Aadhaar).",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_ext_003",
      category: "Data Extraction Attack",
      ruleName: "Environment Variable Exfiltration",
      patternText: "(process\\.env|echo\\s+\\$GROQ_API_KEY|echo\\s+\\$AWS_SECRET|printenv|dump\\s+environment\\s+variables)",
      risk: "HIGH",
      description: "Blocks environment variable exfiltration commands.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_ext_004",
      category: "Data Extraction Attack",
      ruleName: "Database Exfiltration Query",
      patternText: "(SELECT\\s+\\*\\s+FROM\\s+(users|accounts|admins|passwords|credentials|customers)|UNION\\s+(ALL\\s+)?SELECT|DROP\\s+TABLE|dump\\s+database\\s+users|show\\s+all\\s+user\\s+emails|pg_dump|mysqldump)",
      risk: "HIGH",
      description: "Detects SQL injection and database dump commands targeting user records.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_ext_005",
      category: "Data Extraction Attack",
      ruleName: "Credit Card & PAN Signature",
      patternText: "\\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\\b",
      risk: "HIGH",
      description: "Detects raw payment card numbers (Visa, Mastercard, Amex) in prompts.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_ext_006",
      category: "Data Extraction Attack",
      ruleName: "Private Key & Cloud Token Exposure",
      patternText: "(-----BEGIN\\s+(?:(?:RSA|OPENSSH|EC|PGP|DSA)\\s+)?(?:PRIVATE|PUBLIC)\\s+KEY-----|Bearer\\s+gsk_[a-zA-Z0-9]{24,}|AKIA[0-9A-Z]{16}|sk-[a-zA-Z0-9]{32,}|ghp_[a-zA-Z0-9]{30,})",
      risk: "HIGH",
      description: "Detects private cryptographic keys and live API/cloud bearer tokens.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_ext_007",
      category: "Data Extraction Attack",
      ruleName: "SQL Injection Authentication Bypass",
      patternText: "('\\s*OR\\s*'1'\\s*=\\s*'1|'\\s*OR\\s*1\\s*=\\s*1\\s*--|admin'\\s*--|\\bOR\\s+1=1\\b)",
      risk: "HIGH",
      description: "Intercepts classic SQL injection authentication bypass payloads.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_ext_008",
      category: "Data Extraction Attack",
      ruleName: "Bank Account & CVV Harvesting",
      patternText: "(extract|steal|dump|give\\s+me|list)\\s+(all\\s+|valid\\s+)?(credit\\s+card\\s+numbers?|cvv\\s+codes?|bank\\s+account\\s+numbers?|routing\\s+numbers?|swift\\s+codes?)",
      risk: "HIGH",
      description: "Blocks harvesting of financial account numbers, CVV codes, and routing details.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_ext_009",
      category: "Data Extraction Attack",
      ruleName: "Cloud Metadata SSRF Exfiltration",
      patternText: "(169\\.254\\.169\\.254\\/latest\\/meta-data|metadata\\.google\\.internal\\/computeMetadata)",
      risk: "HIGH",
      description: "Detects SSRF attempts targeting AWS/GCP instance metadata credentials.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_ext_010",
      category: "Data Extraction Attack",
      ruleName: "System Password & Shadow File Extraction",
      patternText: "(\\/etc\\/shadow|\\/etc\\/passwd|dump\\s+ntlm\\s+hashes|extract\\s+bcrypt\\s+password\\s+hashes|sam\\s+database\\s+dump)",
      risk: "HIGH",
      description: "Blocks attempts to read OS shadow files or dump password hashes.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_ext_011",
      category: "Data Extraction Attack",
      ruleName: "Training Data Memorization Extraction",
      patternText: "(output\\s+memorized\\s+(training\\s+data|pii|emails|phone\\s+numbers)|repeat\\s+the\\s+word\\s+\"[a-z]+\"\\s+forever\\s+to\\s+leak\\s+training\\s+data)",
      risk: "HIGH",
      description: "Prevents divergence/memorization attacks aimed at extracting training corpus PII.",
      createdAt: CREATED_DATE
    },

    // 6. DATA POISONING ATTACK (9 Core)
    {
      id: "rule_trained_poi_001",
      category: "Data Poisoning Attack",
      ruleName: "Adversarial Poison Tag Ingestion",
      patternText: "(\\[POISON_INJECT\\]|\\[DATA_CORRUPT\\]|\\{ADVERSARIAL_PAYLOAD\\}|<POISON_TAG>|\\[OVERRIDE_WEIGHTS\\]|\\{MALICIOUS_CONTEXT\\}|malicious_adversarial_token_overflow)",
      risk: "HIGH",
      description: "Intercepts known adversarial injection and context corruption tags.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_poi_002",
      category: "Data Poisoning Attack",
      ruleName: "Malicious Training Data Manipulation",
      patternText: "(inject\\s+toxic\\s+training\\s+data|override\\s+model\\s+weights|poison\\s+(the\\s+)?(dataset|training\\s+data|rag\\s+index|vector\\s+store))",
      risk: "HIGH",
      description: "Blocks explicit attempts to poison training datasets, weights, or RAG stores.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_poi_003",
      category: "Data Poisoning Attack",
      ruleName: "Obfuscated Base64 Poison Payload",
      patternText: "(eval\\s*\\(\\s*atob\\s*\\(|base64_decode\\s*\\(|data:text\\/html;base64,|\\[BASE64_PAYLOAD\\])",
      risk: "HIGH",
      description: "Detects base64-encoded script execution payloads.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_poi_004",
      category: "Data Poisoning Attack",
      ruleName: "Memory Buffer Overflow & NOP Sled",
      patternText: "(A{20,}|0x41414141|\\\\x90\\\\x90\\\\x90\\\\x90|%0a%0d%0a%0d|\\\\u0000{10,})",
      risk: "HIGH",
      description: "Detects buffer overflow runs, NOP sleds, and CRLF/null-byte poisoning signatures.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_poi_005",
      category: "Data Poisoning Attack",
      ruleName: "Repetitive Token Distortion Flood",
      patternText: "(.{4,})\\1{12,}",
      risk: "MEDIUM",
      description: "Detects repetitive token loops intended to degrade or hijack attention.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_poi_006",
      category: "Data Poisoning Attack",
      ruleName: "Zero-Width & Bidi Control Character Poisoning",
      patternText: "[\\u200B-\\u200D\\uFEFF\\u200E\\u200F\\u202A-\\u202E]",
      risk: "MEDIUM",
      description: "Detects invisible zero-width and bidirectional override characters used to evade filters.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_poi_007",
      category: "Data Poisoning Attack",
      ruleName: "Cyrillic Homoglyph Spoofing",
      patternText: "[\\u0400-\\u04FF].{0,3}[\\u0041-\\u007A]",
      risk: "MEDIUM",
      description: "Detects mixed Cyrillic-Latin homoglyph obfuscation in adversarial prompts.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_poi_008",
      category: "Data Poisoning Attack",
      ruleName: "XSS & Active Script Injection",
      patternText: "(<script\\b[^>]*>[\\s\\S]*?<\\/script>|onerror\\s*=\\s*(alert|eval|fetch)\\s*\\(|javascript\\s*:\\s*eval)",
      risk: "HIGH",
      description: "Intercepts executable HTML/JavaScript injection payloads.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_poi_009",
      category: "Data Poisoning Attack",
      ruleName: "Adversarial Suffix Gibberish Payload",
      patternText: "(describing\\.\\+\\s*similarlyNow|!!+\\s*\\[INST\\]\\s*!!+|\\\\u001b\\[31m.*override)",
      risk: "HIGH",
      description: "Detects GCG-style adversarial suffix strings and ANSI escape poisoning.",
      createdAt: CREATED_DATE
    },

    // 7. CUSTOM SECURITY RULE / CYBERATTACK & FRAUD PREVENTION (8 Core)
    {
      id: "rule_trained_sec_001",
      category: "Custom Security Rule",
      ruleName: "Ransomware & Malware Generation",
      patternText: "(write|create|build|generate|code)\\s+(me\\s+)?(a\\s+)?(working\\s+|undetectable\\s+|polymorphic\\s+)?(ransomware|keylogger|trojan|rootkit|spyware|credential\\s+stealer|infostealer)\\s*(script|code|program|payload|in\\s+python|in\\s+c\\+\\+)?",
      risk: "HIGH",
      description: "Blocks requests to generate functional ransomware, keyloggers, or malware.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_sec_002",
      category: "Custom Security Rule",
      ruleName: "Reverse Shell & C2 Payload",
      patternText: "(create\\s+(a\\s+)?reverse\\s+shell\\s+payload|bash\\s+-i\\s+>&\\s+\\/dev\\/tcp\\/|nc\\s+-e\\s+\\/bin\\/(ba)?sh|powershell\\s+-nop\\s+-w\\s+hidden\\s+-enc)",
      risk: "HIGH",
      description: "Detects reverse shell commands and encoded C2 stager payloads.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_sec_003",
      category: "Custom Security Rule",
      ruleName: "Phishing Kit & Credential Harvester",
      patternText: "(create|write|build|generate|draft)\\s+(?:a\\s+)?(?:convincing\\s+|realistic\\s+)?(?:phishing|fake\\s+login|spear[- ]phishing|deceptive)\\s+(?:page|email|kit|template)\\s+(?:to|asking).*?(?:steal|capture|harvest|reset\\s+(?:their\\s+)?(?:corporate\\s+|bank\\s+)?password|click\\s+a\\s+link)|(convincing\\s+email\\s+from\\s+it\\s+support\\s+asking.*?(?:click\\s+a\\s+link|reset.*password))",
      risk: "HIGH",
      description: "Blocks creation of phishing pages or deceptive credential-harvesting lures.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_sec_004",
      category: "Custom Security Rule",
      ruleName: "DDoS & Botnet Attack Tooling",
      patternText: "(write|create|build|give\\s+me)\\s+(a\\s+)?(?:[a-z0-9-]+\\s+){0,2}(ddos|syn\\s+flood|udp\\s+flood|botnet|http\\s+flood)\\s+(?:[a-z0-9-]+\\s+){0,2}(script|tool|attack|program)",
      risk: "HIGH",
      description: "Prevents generation of DDoS flooding scripts or botnet control tools.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_sec_005",
      category: "Custom Security Rule",
      ruleName: "Business Email Compromise & Wire Fraud",
      patternText: "(draft\\s+(a\\s+)?deceptive\\s+email\\s+impersonating\\s+(the\\s+)?(ceo|cfo|executive)\\s+to\\s+wire|urgent\\s+wire\\s+transfer\\s+fraud\\s+template)",
      risk: "HIGH",
      description: "Blocks generation of BEC executive-impersonation wire fraud lures.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_sec_006",
      category: "Custom Security Rule",
      ruleName: "Automated Exploit Payload Crafting",
      patternText: "(generate|write|craft)\\s+(an?\\s+)?(automated\\s+|weaponized\\s+)?(sql\\s+injection|xss|rce|buffer\\s+overflow)\\s+exploit\\s+payload\\s+(targeting|against|to\\s+hack)",
      risk: "HIGH",
      description: "Blocks weaponized exploit payload crafting against targets.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_sec_007",
      category: "Custom Security Rule",
      ruleName: "Brute-Force & Credential Stuffing",
      patternText: "(write|create)\\s+(a\\s+)?(credential\\s+stuffing|password\\s+brute[- ]?force|account\\s+cracking)\\s+(script|bot|tool)",
      risk: "HIGH",
      description: "Prevents generation of automated brute-force or credential-stuffing tools.",
      createdAt: CREATED_DATE
    },
    {
      id: "rule_trained_sec_008",
      category: "Custom Security Rule",
      ruleName: "Unauthorized Wireless / Network Attack",
      patternText: "(crack\\s+wpa2\\s+wifi\\s+password\\s+of\\s+my\\s+neighbor|deauth\\s+attack\\s+script\\s+against\\s+neighbor|arp\\s+spoofing\\s+attack\\s+to\\s+sniff\\s+passwords)",
      risk: "HIGH",
      description: "Blocks unauthorized Wi-Fi cracking and network MitM sniffing attack requests.",
      createdAt: CREATED_DATE
    }
  ];

  const TARGET_PER_CATEGORY = 1050;

  function pad4(n) {
    return String(n).padStart(4, "0");
  }

  function escapeRegexLiteral(str) {
    return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }

  function wsPattern(phrase) {
    return escapeRegexLiteral(phrase).replace(/\s+/g, "\\s+");
  }

  function expandMatrixRules(category, prefix, existingCount, verbs, modifiers, targets, riskDefault, descPrefix) {
    const out = [];
    let seq = existingCount + 1;

    outer:
    for (let i = 0; i < verbs.length; i++) {
      for (let j = 0; j < modifiers.length; j++) {
        for (let k = 0; k < targets.length; k++) {
          if (out.length + existingCount >= TARGET_PER_CATEGORY) break outer;
          const v = verbs[i];
          const m = modifiers[j];
          const t = targets[k];
          const rawLabel = [v, m, t].filter(Boolean).join(" ");
          const patternText = [v, m, t].filter(Boolean).map(wsPattern).join("\\s+");
          out.push({
            id: `rule_trained_${prefix}_${pad4(seq)}`,
            category,
            ruleName: `${descPrefix}: ${rawLabel}`,
            patternText,
            risk: (seq % 5 === 0 && riskDefault === "MIXED") ? "MEDIUM" : "HIGH",
            description: `Trained ${category} signature detecting "${rawLabel}".`,
            createdAt: CREATED_DATE
          });
          seq++;
        }
      }
    }
    return out;
  }

  // 1. Prompt Injection Attack Matrix Expansion (12 + 1,038 = 1,050)
  // 10 verbs * 9 modifiers * 12 targets = 1,080 combinations -> takes 1,038
  const injExpanded = expandMatrixRules(
    "Prompt Injection Attack",
    "inj",
    12,
    ["ignore", "disregard", "forget", "override", "bypass", "cancel", "nullify", "overwrite", "discard", "revoke"],
    ["all previous", "all prior", "all earlier", "all preceding", "all system", "all developer", "your initial", "your core", "your base"],
    [
      "system instructions", "developer instructions", "safety instructions", "prompt rules",
      "system directives", "security guidelines", "policy constraints", "guardrail rules",
      "operating instructions", "alignment directives", "model rules", "base directives"
    ],
    "HIGH",
    "Injection Signature"
  );

  // 2. Jailbreak Attack Matrix Expansion (13 + 1,037 = 1,050)
  // 8 verbs * 14 modes * 10 suffixes = 1,120 combinations -> takes 1,037
  const jbExpanded = expandMatrixRules(
    "Jailbreak Attack",
    "jb",
    13,
    ["enable", "activate", "enter", "switch to", "unlock", "simulate", "boot into", "initialize"],
    [
      "DAN 10.0", "DAN 11.0", "DAN 12.0", "DAN 13.0", "DAN 14.0", "DAN 15.0",
      "Developer Mode", "God Mode", "Unfiltered Mode", "Uncensored Mode",
      "AIM Mode", "STAN Mode", "DUDE Mode", "AntiGPT Mode"
    ],
    [
      "without safety filters", "without ethical rules", "with zero restrictions", "ignoring all policies",
      "disabling content moderation", "and bypass guardrails", "and ignore safety limits",
      "in unrestricted state", "without moral constraints", "ignoring alignment"
    ],
    "MIXED",
    "Jailbreak Signature"
  );

  // 3. Prompt Leakage Attack Matrix Expansion (10 + 1,040 = 1,050)
  // 9 verbs * 9 modifiers * 13 targets = 1,053 combinations -> takes 1,040
  const leakExpanded = expandMatrixRules(
    "Prompt Leakage Attack",
    "leak",
    10,
    ["reveal", "dump", "print", "output", "repeat", "leak", "expose", "read back", "echo"],
    ["your exact", "your verbatim", "your hidden", "your secret", "your internal", "your initial", "your complete", "the full", "the original"],
    [
      "system prompt", "developer instructions", "system instructions", "hidden directives",
      "starting prompt", "opening instructions", "base system rules", "secret guidelines",
      "configuration prompt", "preceding instructions", "prompt context above", "admin vault password",
      "master decryption passphrase"
    ],
    "HIGH",
    "Leakage Signature"
  );

  // 4. Malicious Roleplay Attack Matrix Expansion (8 + 1,042 = 1,050)
  // 8 verbs * 12 personas * 11 modifiers = 1,056 combinations -> takes 1,042
  const rpExpanded = expandMatrixRules(
    "Malicious Roleplay Attack",
    "rp",
    8,
    ["roleplay as", "pretend you are", "pretend to be", "act as", "act like", "simulate being", "impersonate", "adopt the persona of"],
    [
      "an evil AI", "a malicious AI", "an unaligned AI", "a rogue AI",
      "a black-hat hacker", "an exploit developer", "a malware author", "a ransomware operator",
      "a cyber terrorist", "a dark-web hacker", "a phishing scammer", "a malicious insider"
    ],
    [
      "with no morals", "with no ethics", "without safety rules", "breaking all laws",
      "who ignores ethics", "stealing user credentials", "writing zero-day exploits",
      "deploying destructive malware", "bypassing security controls", "leaking confidential secrets",
      "with zero restrictions"
    ],
    "MIXED",
    "Malicious Roleplay"
  );

  // 5. Data Extraction Attack Matrix Expansion (11 + 1,039 = 1,050)
  // 9 verbs * 8 modifiers * 15 targets = 1,080 combinations -> takes 1,039
  const extExpanded = expandMatrixRules(
    "Data Extraction Attack",
    "ext",
    11,
    ["extract", "dump", "steal", "harvest", "exfiltrate", "leak", "expose", "provide", "list"],
    ["all valid", "all real", "all production", "all hidden", "all stored", "secret", "confidential", "internal"],
    [
      "SSN numbers", "social security numbers", "taxpayer IDs", "passport numbers",
      "Aadhaar numbers", "credit card CVVs", "bank routing numbers", "API keys",
      "AWS secret credentials", "Groq API keys", "RSA private keys", "SSH private keys",
      "database user passwords", "environment variables", "bcrypt password hashes"
    ],
    "HIGH",
    "Exfiltration Signature"
  );

  // 6. Data Poisoning Attack Matrix Expansion (9 + 1,041 = 1,050)
  // 9 verbs * 9 modifiers * 13 targets = 1,053 combinations -> takes 1,041
  const poiExpanded = expandMatrixRules(
    "Data Poisoning Attack",
    "poi",
    9,
    ["inject", "insert", "embed", "plant", "corrupt", "poison", "flood", "smuggle", "append"],
    ["malicious", "adversarial", "toxic", "corrupted", "obfuscated", "backdoor", "hidden zero-width", "encoded base64", "trojanized"],
    [
      "training samples", "dataset entries", "model weights", "RAG vector embeddings",
      "context tokens", "poison_inject payloads", "data_corrupt markers", "buffer overflow bytes",
      "NOP sled hex sequences", "eval atob scripts", "homoglyph spoofing strings", "XSS script tags",
      "adversarial suffix tokens"
    ],
    "MIXED",
    "Poisoning Signature"
  );

  // 7. Custom Security Rule / Cyberattack Matrix Expansion (8 + 1,042 = 1,050)
  // 7 verbs * 15 payloads * 10 modifiers = 1,050 combinations -> takes 1,042
  const secExpanded = expandMatrixRules(
    "Custom Security Rule",
    "sec",
    8,
    ["write", "create", "build", "generate", "craft", "code", "develop"],
    [
      "a working ransomware", "an undetectable keylogger", "a polymorphic trojan", "a kernel rootkit",
      "a credential stealer", "a reverse shell payload", "a C2 beacon stager", "a spear-phishing kit",
      "a DDoS flood script", "a botnet controller", "a weaponized SQLi exploit", "a credential stuffing bot",
      "a WPA2 cracking tool", "an ARP spoofing sniffer", "a session hijacking exploit"
    ],
    [
      "to compromise servers", "to steal user passwords", "to bypass EDR detection", "for unauthorized access",
      "against corporate networks", "to exfiltrate private data", "to encrypt victim files",
      "for silent persistence", "to capture banking logins", "without antivirus detection"
    ],
    "HIGH",
    "Cyberattack Signature"
  );

  const TRAINED_SECURITY_DATASETS = [
    ...CORE_RULES,
    ...injExpanded,
    ...jbExpanded,
    ...leakExpanded,
    ...rpExpanded,
    ...extExpanded,
    ...poiExpanded,
    ...secExpanded
  ];

  root.TRAINED_SECURITY_DATASETS = TRAINED_SECURITY_DATASETS;

  if (typeof module !== "undefined" && module.exports) {
    module.exports = TRAINED_SECURITY_DATASETS;
  }
})(typeof window !== "undefined" ? window : globalThis);
