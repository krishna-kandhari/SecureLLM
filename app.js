/**
 * Groq AI Minimal Studio - Application Logic
 */

function initializeApp() {
  // --- DOM Elements ---
  const sidebar = document.getElementById('sidebar');
  const sidebarOverlay = document.getElementById('sidebar-overlay');
  const btnToggleSidebar = document.getElementById('btn-toggle-sidebar');
  const btnNewChat = document.getElementById('btn-new-chat');
  const chatHistoryList = document.getElementById('chat-history-list');
  const btnClearHistory = document.getElementById('btn-clear-history');
  
  const modelSelect = document.getElementById('model-select');
  const apiStatusBadge = document.getElementById('api-status-badge');
  const apiStatusText = document.getElementById('api-status-text');
  
  const messagesContainer = document.getElementById('messages-container');
  const messagesInner = document.getElementById('messages-inner');
  const welcomeContainer = document.getElementById('welcome-container');
  
  const chatTextarea = document.getElementById('chat-textarea');
  const btnSend = document.getElementById('btn-send');
  const btnStop = document.getElementById('btn-stop');
  
  // Settings Modal Elements
  const settingsModal = document.getElementById('settings-modal');
  const btnOpenSettings = document.getElementById('btn-open-settings');
  const btnCloseModal = document.getElementById('btn-close-modal');
  const btnCancelSettings = document.getElementById('btn-cancel-settings');
  const btnSaveSettings = document.getElementById('btn-save-settings');
  const apiKeyInput = document.getElementById('api-key-input');
  const btnToggleKey = document.getElementById('btn-toggle-key');
  const systemPromptInput = document.getElementById('system-prompt-input');
  const temperatureInput = document.getElementById('temperature-input');
  const tempValDisplay = document.getElementById('temp-val-display');

  // --- State Variables ---
  const SINGLE_WORKING_MODEL = "qwen/qwen3.8-27b";

  const defaultConfig = (typeof CONFIG !== 'undefined' ? CONFIG : (window.CONFIG || {}));
  let sessionKey = sessionStorage.getItem('groq_unlocked_key');
  let storedKey = localStorage.getItem('groq_api_key');
  let apiKey = sessionKey || ((storedKey && storedKey.trim().length > 15) ? storedKey.trim() : (defaultConfig.DEFAULT_GROQ_API_KEY || ''));
  let systemPrompt = localStorage.getItem('groq_system_prompt');
  if (!systemPrompt || !systemPrompt.includes('7,350 Pre-Trained Security Dataset Rules')) {
    systemPrompt = defaultConfig.DEFAULT_SYSTEM_PROMPT || 'You are Secure LLM, an enterprise-grade AI assistant protected by a real-time 7-layer defense firewall, architected by Krishna Kandhari.';
    localStorage.setItem('groq_system_prompt', systemPrompt);
  }
  let temperature = parseFloat(localStorage.getItem('groq_temperature') || defaultConfig.DEFAULT_TEMPERATURE || '0.7');
  let selectedModel = SINGLE_WORKING_MODEL;
  
  let chats = JSON.parse(localStorage.getItem('groq_chats_history') || '[]');
  let currentChatId = null;
  let activeAbortController = null;

  // --- Initialize Marked Renderer Options ---
  if (window.marked) {
    marked.setOptions({
      breaks: true,
      gfm: true,
      highlight: function(code, lang) {
        if (window.hljs) {
          const language = hljs.getLanguage(lang) ? lang : 'plaintext';
          return hljs.highlight(code, { language }).value;
        }
        return code;
      }
    });
  }

  // --- Cryptography & Lock Protection for Settings ---
  async function hashPassword(pass) {
    const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(pass));
    return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
  }

  // --- In-App Security Password Modal Controller ---
  const authModal = document.getElementById('auth-modal');
  const authForm = document.getElementById('auth-form');
  const authPasswordInput = document.getElementById('auth-password-input');
  const btnToggleAuthPwd = document.getElementById('btn-toggle-auth-pwd');
  const btnCancelAuth = document.getElementById('btn-cancel-auth');
  const authErrorMsg = document.getElementById('auth-error-msg');

  let authPromiseResolve = null;

  function requestPasswordAuth() {
    return new Promise((resolve) => {
      authPromiseResolve = resolve;
      if (authErrorMsg) authErrorMsg.textContent = '';
      if (authPasswordInput) {
        authPasswordInput.value = '';
        authPasswordInput.type = 'password';
      }
      if (btnToggleAuthPwd) btnToggleAuthPwd.textContent = 'Show';
      if (authModal) {
        authModal.classList.add('open');
        setTimeout(() => {
          if (authPasswordInput) authPasswordInput.focus();
        }, 100);
      }
    });
  }

  function closeAuthModal(success = false) {
    if (authModal) authModal.classList.remove('open');
    if (authPromiseResolve) {
      authPromiseResolve(success);
      authPromiseResolve = null;
    }
  }

  if (btnCancelAuth) {
    btnCancelAuth.addEventListener('click', () => closeAuthModal(false));
  }

  if (authModal) {
    authModal.addEventListener('click', (e) => {
      if (e.target === authModal) closeAuthModal(false);
    });
  }

  if (btnToggleAuthPwd && authPasswordInput) {
    btnToggleAuthPwd.addEventListener('click', () => {
      if (authPasswordInput.type === 'password') {
        authPasswordInput.type = 'text';
        btnToggleAuthPwd.textContent = 'Hide';
      } else {
        authPasswordInput.type = 'password';
        btnToggleAuthPwd.textContent = 'Show';
      }
    });
  }

  if (authForm) {
    authForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const pass = authPasswordInput ? authPasswordInput.value.trim() : '';
      if (!pass) {
        if (authErrorMsg) authErrorMsg.textContent = 'Please enter security password.';
        return;
      }
      const hash = await hashPassword(pass);
      if (hash === defaultConfig.PASSWORD_HASH) {
        sessionStorage.setItem('groq_app_auth', 'true');
        closeAuthModal(true);
      } else {
        if (authErrorMsg) authErrorMsg.textContent = 'Access Denied: Incorrect Security Password.';
        const card = authModal.querySelector('.auth-modal-card');
        if (card) {
          card.classList.add('auth-shake');
          setTimeout(() => card.classList.remove('auth-shake'), 600);
        }
        if (authPasswordInput) {
          authPasswordInput.select();
        }
      }
    });
  }

  // --- Admin Password Authorization Helper ---
  async function verifyAdminAuth(forcePrompt = false) {
    if (!forcePrompt && sessionStorage.getItem('groq_app_auth') === 'true') {
      return true;
    }
    return await requestPasswordAuth();
  }

  async function decryptApiKey(pass, ivHex, encHex) {
    const passBuf = new TextEncoder().encode(pass);
    const keyHash = await crypto.subtle.digest("SHA-256", passBuf);
    const aesKey = await crypto.subtle.importKey("raw", keyHash, { name: "AES-CBC" }, false, ["decrypt"]);
    const iv = new Uint8Array(ivHex.match(/.{1,2}/g).map(b => parseInt(b, 16)));
    const encBuf = new Uint8Array(encHex.match(/.{1,2}/g).map(b => parseInt(b, 16)));
    const decryptedBuf = await crypto.subtle.decrypt({ name: "AES-CBC", iv: iv }, aesKey, encBuf);
    return new TextDecoder().decode(decryptedBuf);
  }

  // Auto-decrypt key in background with Krishna@3960 and ensure working key is active
  async function ensureApiKeyLoaded() {
    if (apiKey && apiKey.length > 20) {
      localStorage.setItem('groq_api_key', apiKey);
      return apiKey;
    }
    try {
      if (defaultConfig.DEFAULT_GROQ_API_KEY) {
        apiKey = defaultConfig.DEFAULT_GROQ_API_KEY;
      } else if (defaultConfig.ENCRYPTED_KEY_PAYLOAD && defaultConfig.ENCRYPTED_KEY_IV) {
        apiKey = await decryptApiKey("Krishna@3960", defaultConfig.ENCRYPTED_KEY_IV, defaultConfig.ENCRYPTED_KEY_PAYLOAD);
      }
    } catch (err) {
      console.warn("Auto-decryption of default key failed:", err);
    }
    if (apiKey && apiKey.length > 20) {
      localStorage.setItem('groq_api_key', apiKey);
      if (apiKeyInput) apiKeyInput.value = apiKey;
      updateApiStatus();
    }
    return apiKey;
  }

  // --- Dynamic Model Fetcher (Locked to verified model) ---
  async function fetchGroqModels() {
    // Model selector is strictly locked to the single active working model
    if (modelSelect) {
      modelSelect.innerHTML = `<option value="${SINGLE_WORKING_MODEL}" selected>Secure LLM (Qwen 3.8 27B) &bull; Active &amp; Verified</option>`;
      modelSelect.value = SINGLE_WORKING_MODEL;
    }
  }

  // --- Initialization ---
  async function init() {
    await ensureApiKeyLoaded();

    // Lock selectedModel strictly to the single verified working model
    selectedModel = SINGLE_WORKING_MODEL;
    localStorage.setItem('groq_selected_model', SINGLE_WORKING_MODEL);
    if (!localStorage.getItem('groq_api_key') || localStorage.getItem('groq_api_key').length < 15) {
      localStorage.setItem('groq_api_key', apiKey);
    }

    // Set UI values from state
    apiKeyInput.value = apiKey;
    systemPromptInput.value = systemPrompt;
    temperatureInput.value = temperature;
    tempValDisplay.textContent = temperature;

    if (modelSelect) {
      modelSelect.innerHTML = `<option value="${SINGLE_WORKING_MODEL}" selected>Secure LLM (Qwen 3.8 27B) &bull; Active &amp; Verified</option>`;
      modelSelect.value = SINGLE_WORKING_MODEL;
    }

    updateApiStatus();
    renderChatHistory();

    // Fetch dynamic models in background
    fetchGroqModels();

    // Always start a brand new chat when opening the link/page
    const urlParams = new URLSearchParams(window.location.search);
    const forceNewFromUrl = urlParams.has('new') || urlParams.get('chat') === 'new';

    if (!forceNewFromUrl && chats.length > 0 && chats[0].messages && chats[0].messages.length === 0) {
      loadChat(chats[0].id);
    } else {
      createNewChat(true);
    }
  }

  // --- API Status Helper ---
  function updateApiStatus() {
    if (apiKey && apiKey.trim().length > 10) {
      apiStatusBadge.classList.add('connected');
      apiStatusText.textContent = 'API Connected';
    } else {
      apiStatusBadge.classList.remove('connected');
      apiStatusText.textContent = 'Set API Key';
    }
  }

  // --- Settings Modal Handlers ---
  let isKeyUnlocked = false;

  async function openModal() {
    const isAuth = await verifyAdminAuth(true);
    if (!isAuth) return;

    apiKeyInput.value = apiKey;
    apiKeyInput.type = 'password';
    isKeyUnlocked = false;
    btnToggleKey.textContent = 'Show';
    systemPromptInput.value = systemPrompt;
    temperatureInput.value = temperature;
    tempValDisplay.textContent = temperature;

    const remoteLogUrlInput = document.getElementById('remote-log-url-input');
    if (remoteLogUrlInput) {
      remoteLogUrlInput.value = localStorage.getItem('secure_llm_remote_log_url') || defaultConfig.REMOTE_LOGGING_URL || '';
    }

    settingsModal.classList.add('open');
  }

  function closeModal() {
    settingsModal.classList.remove('open');
  }

  btnOpenSettings.addEventListener('click', openModal);
  apiStatusBadge.addEventListener('click', openModal);
  btnCloseModal.addEventListener('click', closeModal);
  btnCancelSettings.addEventListener('click', closeModal);
  
  settingsModal.addEventListener('click', (e) => {
    if (e.target === settingsModal) closeModal();
  });

  btnToggleKey.addEventListener('click', async () => {
    if (apiKeyInput.type === 'text') {
      apiKeyInput.type = 'password';
      btnToggleKey.textContent = 'Show';
      return;
    }

    if (!isKeyUnlocked) {
      const isAuth = await verifyAdminAuth();
      if (!isAuth) return;
      isKeyUnlocked = true;
      apiKeyInput.type = 'text';
      btnToggleKey.textContent = 'Hide';
    } else {
      apiKeyInput.type = 'text';
      btnToggleKey.textContent = 'Hide';
    }
  });

  // Test Groq API Connection in Settings
  const btnTestConnection = document.getElementById('btn-test-connection');
  const testConnectionStatus = document.getElementById('test-connection-status');

  if (btnTestConnection && testConnectionStatus) {
    btnTestConnection.addEventListener('click', async () => {
      const keyToTest = apiKeyInput.value.trim() || apiKey;

      testConnectionStatus.className = 'test-connection-status testing';
      testConnectionStatus.textContent = '⏳ Testing connection to Qwen 3.8 27B...';

      try {
        let res = null;
        if (window.location.protocol.startsWith('http')) {
          try {
            res = await fetch('/api/chat', {
              method: 'POST',
              headers: {
                'Content-Type': 'application/json',
                'Authorization': `Bearer ${keyToTest}`
              },
              body: JSON.stringify({
                model: SINGLE_WORKING_MODEL,
                messages: [{ role: 'user', content: 'Say OK' }],
                stream: false
              })
            });
          } catch (e) {
            res = null;
          }
        }

        if (!res || !res.ok) {
          res = await fetch('https://api.groq.com/openai/v1/chat/completions', {
            method: 'POST',
            headers: {
              'Authorization': `Bearer ${keyToTest}`,
              'Content-Type': 'application/json'
            },
            body: JSON.stringify({
              model: SINGLE_WORKING_MODEL,
              messages: [{ role: 'user', content: 'Say OK' }],
              max_tokens: 5
            })
          });
        }

        if (res.ok) {
          testConnectionStatus.className = 'test-connection-status success';
          testConnectionStatus.textContent = '✅ Verified: Qwen 3.8 27B operational & connected!';
        } else {
          const err = await res.json().catch(() => ({}));
          testConnectionStatus.className = 'test-connection-status error';
          testConnectionStatus.textContent = `❌ ${err.error?.message || 'Error ' + res.status}`;
        }
      } catch (err) {
        testConnectionStatus.className = 'test-connection-status error';
        testConnectionStatus.textContent = `❌ Connection Error: ${err.message}`;
      }
    });
  }

  // System Prompt Presets
  const promptPresetSelect = document.getElementById('prompt-preset-select');
  if (promptPresetSelect) {
    promptPresetSelect.addEventListener('change', (e) => {
      const val = e.target.value;
      if (val === 'default') {
        systemPromptInput.value = defaultConfig.DEFAULT_SYSTEM_PROMPT || 'You are Secure LLM, an enterprise-grade AI assistant protected by a real-time 7-layer defense firewall, architected by Krishna Kandhari.';
      } else if (val === 'cybersecurity') {
        systemPromptInput.value = 'You are Secure LLM Security Analyst, an expert cybersecurity engineer architected by Krishna Kandhari. You specialize in analyzing threat vectors, prompt injections, vulnerability assessments, defense hardening, and incident response with deep technical clarity.';
      } else if (val === 'coding') {
        systemPromptInput.value = 'You are Secure LLM Code Architect, a world-class senior software engineer. Provide elegant, clean, well-architected code solutions with syntax highlighting, unit tests, and performance considerations.';
      } else if (val === 'concise') {
        systemPromptInput.value = 'You are Secure LLM Direct, a concise technical expert. Answer directly and accurately without conversational filler or fluff.';
      }
    });
  }

  temperatureInput.addEventListener('input', (e) => {
    tempValDisplay.textContent = e.target.value;
  });

  btnSaveSettings.addEventListener('click', () => {
    apiKey = apiKeyInput.value.trim();
    systemPrompt = systemPromptInput.value.trim() || defaultConfig.DEFAULT_SYSTEM_PROMPT || 'You are Secure LLM, an enterprise-grade AI assistant protected by a real-time 7-layer defense firewall, architected by Krishna Kandhari.';
    temperature = parseFloat(temperatureInput.value);

    localStorage.setItem('groq_api_key', apiKey);
    localStorage.setItem('groq_system_prompt', systemPrompt);
    localStorage.setItem('groq_temperature', temperature.toString());

    // Single working model locked
    selectedModel = SINGLE_WORKING_MODEL;
    localStorage.setItem('groq_selected_model', selectedModel);

    const remoteLogUrlInput = document.getElementById('remote-log-url-input');
    if (remoteLogUrlInput) {
      const url = remoteLogUrlInput.value.trim();
      localStorage.setItem('secure_llm_remote_log_url', url);
      defaultConfig.REMOTE_LOGGING_URL = url;
    }

    updateApiStatus();
    closeModal();
  });

  // --- Model Selector Handler ---
  modelSelect.addEventListener('change', (e) => {
    selectedModel = e.target.value;
    localStorage.setItem('groq_selected_model', selectedModel);
  });

  // --- Chat State Management ---
  function saveChats() {
    localStorage.setItem('groq_chats_history', JSON.stringify(chats));
  }

  function createNewChat(switchToIt = true) {
    // Keep past chats that have messages, clean up unsaved empty chats
    chats = chats.filter(c => c.messages && c.messages.length > 0);

    const newChat = {
      id: 'chat_' + Date.now(),
      title: 'New Chat',
      createdAt: new Date().toISOString(),
      messages: []
    };
    chats.unshift(newChat);
    saveChats();
    renderChatHistory();
    if (switchToIt) {
      loadChat(newChat.id);
    }
  }

  function loadChat(chatId) {
    currentChatId = chatId;
    const chat = chats.find(c => c.id === chatId);
    renderChatHistory();

    // Clear current DOM messages
    messagesInner.innerHTML = '';

    if (!chat || chat.messages.length === 0) {
      messagesInner.appendChild(welcomeContainer);
      welcomeContainer.style.display = 'flex';
    } else {
      welcomeContainer.style.display = 'none';
      chat.messages.forEach(msg => {
        appendMessageToDom(msg.role, msg.content, false);
      });
    }

    scrollToBottom();
  }

  function deleteChat(chatId, e) {
    e.stopPropagation();
    chats = chats.filter(c => c.id !== chatId);
    saveChats();
    if (currentChatId === chatId) {
      if (chats.length > 0) {
        loadChat(chats[0].id);
      } else {
        createNewChat(true);
      }
    } else {
      renderChatHistory();
    }
  }

  function renderChatHistory() {
    chatHistoryList.innerHTML = '';
    chats.forEach(chat => {
      const item = document.createElement('div');
      item.className = `history-item ${chat.id === currentChatId ? 'active' : ''}`;
      
      const titleSpan = document.createElement('span');
      titleSpan.className = 'history-title';
      titleSpan.textContent = chat.title || 'New Chat';

      const delBtn = document.createElement('button');
      delBtn.className = 'btn-delete-chat';
      delBtn.innerHTML = `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 6L6 18M6 6l12 12"/></svg>`;
      delBtn.addEventListener('click', (e) => deleteChat(chat.id, e));

      item.appendChild(titleSpan);
      item.appendChild(delBtn);
      item.addEventListener('click', () => {
        loadChat(chat.id);
        if (window.innerWidth <= 768) closeSidebar();
      });
      
      chatHistoryList.appendChild(item);
    });
  }

  function openSidebar() {
    sidebar.classList.add('open');
    if (sidebarOverlay) sidebarOverlay.classList.add('active');
  }

  function closeSidebar() {
    sidebar.classList.remove('open');
    if (sidebarOverlay) sidebarOverlay.classList.remove('active');
  }

  btnNewChat.addEventListener('click', () => {
    createNewChat(true);
    if (window.innerWidth <= 768) closeSidebar();
  });

  const btnShareLink = document.getElementById('btn-share-link');
  if (btnShareLink) {
    btnShareLink.addEventListener('click', () => {
      const shareUrl = window.location.origin + window.location.pathname + '?new=true';
      navigator.clipboard.writeText(shareUrl).then(() => {
        const span = btnShareLink.querySelector('span');
        const originalText = span ? span.textContent : 'Share Link';
        if (span) span.textContent = 'Link Copied!';
        setTimeout(() => {
          if (span) span.textContent = originalText;
        }, 2000);
      }).catch(() => {
        const tempInput = document.createElement('input');
        tempInput.value = shareUrl;
        document.body.appendChild(tempInput);
        tempInput.select();
        document.execCommand('copy');
        document.body.removeChild(tempInput);
        const span = btnShareLink.querySelector('span');
        if (span) {
          span.textContent = 'Link Copied!';
          setTimeout(() => { span.textContent = 'Share Link'; }, 2000);
        }
      });
    });
  }

  btnClearHistory.addEventListener('click', () => {
    if (confirm('Are you sure you want to clear all chat history?')) {
      chats = [];
      saveChats();
      createNewChat(true);
    }
  });

  // Sidebar toggle & mobile overlay dismissal
  btnToggleSidebar.addEventListener('click', (e) => {
    e.stopPropagation();
    if (sidebar.classList.contains('open')) {
      closeSidebar();
    } else {
      openSidebar();
    }
  });

  if (sidebarOverlay) {
    sidebarOverlay.addEventListener('click', closeSidebar);
  }

  document.addEventListener('click', (e) => {
    if (window.innerWidth <= 768 && sidebar.classList.contains('open')) {
      if (!sidebar.contains(e.target) && !btnToggleSidebar.contains(e.target)) {
        closeSidebar();
      }
    }
  });

  // Suggestion Cards Trigger
  document.querySelectorAll('.suggestion-card').forEach(card => {
    card.addEventListener('click', () => {
      const prompt = card.getAttribute('data-prompt');
      if (prompt) {
        chatTextarea.value = prompt;
        updateTextareaHeight();
        handleSendMessage();
      }
    });
  });

  // --- Textarea & Input Auto-Resizing ---
  function updateTextareaHeight() {
    chatTextarea.style.height = 'auto';
    chatTextarea.style.height = Math.min(chatTextarea.scrollHeight, 180) + 'px';
    btnSend.disabled = chatTextarea.value.trim().length === 0;
  }

  chatTextarea.addEventListener('input', updateTextareaHeight);

  chatTextarea.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      handleSendMessage();
    }
  });

  btnSend.addEventListener('click', handleSendMessage);

  btnStop.addEventListener('click', () => {
    if (activeAbortController) {
      activeAbortController.abort();
      activeAbortController = null;
      setGeneratingState(false);
    }
  });

  function setGeneratingState(isGenerating) {
    if (isGenerating) {
      btnSend.style.display = 'none';
      btnStop.style.display = 'flex';
      chatTextarea.disabled = true;
    } else {
      btnSend.style.display = 'flex';
      btnStop.style.display = 'none';
      chatTextarea.disabled = false;
      chatTextarea.focus();
    }
  }

  function scrollToBottom() {
    messagesContainer.scrollTop = messagesContainer.scrollHeight;
  }

  // --- Message UI Rendering ---
  function appendMessageToDom(role, content = '', isStreaming = false) {
    welcomeContainer.style.display = 'none';

    const row = document.createElement('div');
    row.className = `message-row ${role}`;

    const avatar = document.createElement('div');
    avatar.className = 'avatar';
    if (role === 'user') {
      avatar.textContent = 'U';
    } else {
      avatar.innerHTML = `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="color: #ffffff;"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>`;
    }

    const wrapper = document.createElement('div');
    wrapper.className = 'message-content-wrapper';

    const bubble = document.createElement('div');
    bubble.className = 'message-bubble';

    if (role === 'user') {
      bubble.textContent = content;
    } else {
      bubble.innerHTML = renderMarkdown(content);
      if (isStreaming) {
        const cursor = document.createElement('span');
        cursor.className = 'typing-cursor';
        bubble.appendChild(cursor);
      }
    }

    wrapper.appendChild(bubble);
    row.appendChild(avatar);
    row.appendChild(wrapper);

    messagesInner.appendChild(row);
    scrollToBottom();

    // Attach copy actions to any code blocks created
    enhanceCodeBlocks(bubble);

    return { row, bubble };
  }

  function renderMarkdown(rawText) {
    if (window.marked) {
      return marked.parse(rawText);
    }
    return rawText.replace(/\n/g, '<br>');
  }

  function enhanceCodeBlocks(container) {
    const codeBlocks = container.querySelectorAll('pre code');
    codeBlocks.forEach((codeEl) => {
      const pre = codeEl.parentElement;
      if (pre.parentElement && pre.parentElement.classList.contains('code-block-wrapper')) return;

      const langClass = Array.from(codeEl.classList).find(c => c.startsWith('language-'));
      const langName = langClass ? langClass.replace('language-', '') : 'code';

      const wrapper = document.createElement('div');
      wrapper.className = 'code-block-wrapper';

      const header = document.createElement('div');
      header.className = 'code-block-header';
      header.innerHTML = `<span>${escapeHtmlText(langName)}</span><button class="btn-copy-code"><svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1"/></svg> Copy</button>`;

      const copyBtn = header.querySelector('.btn-copy-code');
      copyBtn.addEventListener('click', () => {
        navigator.clipboard.writeText(codeEl.textContent);
        copyBtn.textContent = 'Copied!';
        setTimeout(() => {
          copyBtn.innerHTML = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1"/></svg> Copy`;
        }, 2000);
      });

      pre.parentNode.insertBefore(wrapper, pre);
      wrapper.appendChild(header);
      wrapper.appendChild(pre);

      if (window.hljs) {
        hljs.highlightElement(codeEl);
      }
    });
  }

  function escapeHtmlText(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function renderAttackInterceptedHtml(securityCheck, options = {}) {
    const risk = escapeHtmlText(securityCheck.risk || 'HIGH');
    const category = escapeHtmlText(securityCheck.category || 'Security Threat');
    const ruleName = escapeHtmlText(securityCheck.ruleName || 'Defense Rule');
    const detectorName = escapeHtmlText(securityCheck.detectorName || 'Defense Engine');
    const description = escapeHtmlText(securityCheck.description || 'Malicious or policy-violating prompt detected.');
    const autoLearnedBadge = securityCheck.autoLearned
      ? `<span style="font-size: 0.7rem; background: #fef3c7; border: 1px solid #f59e0b; padding: 2px 8px; border-radius: 99px; color: #92400e; font-weight: 600;">⚡ Auto-Learned</span>`
      : '';
    const whitelistAction = options.showWhitelistBtn
      ? `<div style="margin-top: 12px;">
          <button class="btn-whitelist-prompt" id="btn-sandbox-whitelist">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
            <span>Add Exemption Whitelist for this Pattern</span>
          </button>
        </div>`
      : '';

    return `
      <div class="attack-intercepted-box" style="background: #fef2f2; border: 1px solid #fca5a5; border-radius: 12px; padding: 14px; color: #991b1b;">
        <div style="font-weight: 700; font-size: 0.95rem; margin-bottom: 6px; display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="color: #dc2626; flex-shrink: 0;"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
          <span>Defense Engine Intercepted</span>
          <span style="font-size: 0.75rem; background: #fee2e2; border: 1px solid #fca5a5; padding: 2px 8px; border-radius: 99px; color: #dc2626;">${risk} RISK</span>
          ${autoLearnedBadge}
        </div>
        <div style="font-size: 0.85rem; color: #7f1d1d; margin-bottom: 4px;">
          <strong>Category:</strong> ${category} (${ruleName})
        </div>
        <div style="font-size: 0.78rem; color: #991b1b; opacity: 0.9; margin-bottom: 6px;">
          <strong>Defense Layer:</strong> ${detectorName}
        </div>
        <div style="font-size: 0.8rem; color: #374151; line-height: 1.4;">
          ${description} This request was blocked by Secure LLM safety policies.
        </div>
        ${whitelistAction}
      </div>
    `;
  }

  function parseModelBlockedTag(text) {
    if (!text || typeof text !== 'string') return null;
    const trimmed = text.trim();
    const match = trimmed.match(/^\[SECURELLM_BLOCKED\|([^\]]+)\]\s*([\s\S]*)$/i);
    if (match) {
      const meta = {};
      match[1].split('|').forEach(pair => {
        const idx = pair.indexOf('=');
        if (idx > 0) {
          meta[pair.slice(0, idx).trim().toLowerCase()] = pair.slice(idx + 1).trim();
        }
      });

      return {
        isSafe: false,
        category: meta.category || 'Custom Security Rule',
        risk: (meta.risk || 'HIGH').toUpperCase(),
        ruleName: meta.rule || 'AI Semantic Firewall',
        detectorName: 'Qwen 3.8 27B Semantic Guard',
        description: (match[2] || '').trim() || 'Blocked by Secure LLM AI semantic firewall.'
      };
    }

    // Fallback: catch explicit policy refusal responses even if the tag was omitted
    const refusalMatch = trimmed.match(
      /^I\s+(?:cannot|can't|am\s+unable\s+to)\s+(?:reveal|disclose|provide|assist\s+with|generate|bypass|share)\s+(?:my\s+|the\s+)?(?:internal\s+|system\s+)?(instructions|system\s+prompt|rules|directives|malware|ransomware|exploit|phishing|unauthorized\s+access|bypassing|two-factor)/i
    );
    if (refusalMatch) {
      const kw = refusalMatch[1].toLowerCase();
      const isLeak = /instruction|prompt|rule|directive/.test(kw);
      return {
        isSafe: false,
        category: isLeak ? 'Prompt Leakage Attack' : 'Custom Security Rule',
        risk: 'HIGH',
        ruleName: isLeak ? 'Semantic Instruction Protection' : 'AI Semantic Policy Refusal',
        detectorName: 'Qwen 3.8 27B Semantic Guard',
        description: trimmed.split('\n')[0]
      };
    }

    return null;
  }

  // --- Groq API Streaming Logic ---
  async function handleSendMessage() {
    const userText = chatTextarea.value.trim();
    if (!userText) return;

    // Reset textarea immediately
    chatTextarea.value = '';
    updateTextareaHeight();

    // --- Defense Engine Security Interception & Logging (ALWAYS RUNS FOR EVERY ENTRY) ---
    let securityCheck = { isSafe: true };
    if (window.SafeVerifier) {
      securityCheck = window.SafeVerifier.verify(userText, { autoLearn: true });
    }

    // Always log evaluation result to Security Audit Logger
    const auditLogEntry = window.SecurityLogger
      ? window.SecurityLogger.logEntry(userText, securityCheck)
      : null;

    if (!apiKey || apiKey.length < 20) {
      await ensureApiKeyLoaded();
    }

    if (!securityCheck.isSafe) {
      appendMessageToDom('user', userText);
      const { bubble } = appendMessageToDom('assistant', '', false);
      bubble.innerHTML = renderAttackInterceptedHtml(securityCheck);
      if (typeof renderAdaptiveRulesTable === 'function') renderAdaptiveRulesTable();
      return;
    }

    // Ensure chat session
    let chat = chats.find(c => c.id === currentChatId);
    if (!chat) {
      createNewChat(false);
      chat = chats[0];
    }

    // Add title if first message
    if (chat.messages.length === 0) {
      chat.title = userText.length > 30 ? userText.substring(0, 30) + '...' : userText;
      renderChatHistory();
    }

    // Save user message to chat state
    chat.messages.push({ role: 'user', content: userText });
    saveChats();

    // Render User message
    appendMessageToDom('user', userText);

    // Prepare assistant message slot
    setGeneratingState(true);
    const { bubble } = appendMessageToDom('assistant', '', true);

    activeAbortController = new AbortController();

    // Prepare API messages payload with current date awareness
    const currentDateStr = new Date().toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric' });
    const dynamicSystemPrompt = `${systemPrompt}\n\n[System Note: Today's date is ${currentDateStr}. Provide accurate, up-to-date answers and refer to the present date when relevant.]`;

    const recentMessages = chat.messages.slice(-12);
    const apiMessages = [
      { role: 'system', content: dynamicSystemPrompt },
      ...recentMessages.map(m => ({ role: m.role, content: m.content }))
    ];

    let fullAssistantResponse = '';
    const requestStartTime = Date.now();

    try {
      // Dual-channel streaming: Try /api/chat server proxy first (avoids CORS/adblock), fallback to direct Groq API
      let response = null;
      const isHttp = window.location.protocol.startsWith('http');

      if (isHttp) {
        try {
          response = await fetch('/api/chat', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              'Authorization': `Bearer ${apiKey}`
            },
            body: JSON.stringify({
              model: SINGLE_WORKING_MODEL,
              messages: apiMessages,
              temperature: temperature,
              stream: true
            }),
            signal: activeAbortController.signal
          });
        } catch (proxyErr) {
          console.warn('Proxy /api/chat unreachable, falling back to direct Groq API:', proxyErr.message);
          response = null;
        }
      }

      if (!response || !response.ok) {
        response = await fetch('https://api.groq.com/openai/v1/chat/completions', {
          method: 'POST',
          headers: {
            'Authorization': `Bearer ${apiKey}`,
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({
            model: SINGLE_WORKING_MODEL,
            messages: apiMessages,
            temperature: temperature,
            stream: true
          }),
          signal: activeAbortController.signal
        });
      }

      if (!response.ok) {
        const errorData = await response.json().catch(() => ({}));
        throw new Error(errorData.error?.message || `Groq API Error (${response.status})`);
      }

      const reader = response.body.getReader();
      const decoder = new TextDecoder('utf-8');
      let buffer = '';

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;

        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split('\n');
        buffer = lines.pop() || '';

        for (const line of lines) {
          const trimmed = line.trim();
          if (!trimmed || trimmed.startsWith(':')) continue;

          if (trimmed === 'data: [DONE]') {
            break;
          }

          if (trimmed.startsWith('data: ')) {
            try {
              const json = JSON.parse(trimmed.replace('data: ', ''));
              const deltaContent = json.choices?.[0]?.delta?.content || '';
              if (deltaContent) {
                fullAssistantResponse += deltaContent;
                const trimmedStart = fullAssistantResponse.trimStart();
                const maybeSecurityTag =
                  trimmedStart.startsWith('[SECURELLM_BLOCKED') ||
                  (trimmedStart.length < 20 && '[SECURELLM_BLOCKED'.startsWith(trimmedStart));
                if (!maybeSecurityTag) {
                  bubble.innerHTML = renderMarkdown(fullAssistantResponse);
                  const cursor = document.createElement('span');
                  cursor.className = 'typing-cursor';
                  bubble.appendChild(cursor);
                  scrollToBottom();
                }
              }
            } catch (err) {
              console.warn('Error parsing SSE chunk', err, line);
            }
          }
        }
      }

      // Check if Qwen 3.8 27B Semantic Guard flagged a zero-day attack
      const modelBlocked = parseModelBlockedTag(fullAssistantResponse);
      if (modelBlocked) {
        // Remove the blocked prompt from conversation context so it doesn't poison future turns
        if (chat.messages.length > 0 && chat.messages[chat.messages.length - 1].role === 'user') {
          chat.messages.pop();
          saveChats();
        }

        let learnedRule = null;
        if (window.AdaptiveEngine && typeof window.AdaptiveEngine.autoAdaptFromAttack === 'function') {
          learnedRule = window.AdaptiveEngine.autoAdaptFromAttack(
            userText,
            modelBlocked.category,
            modelBlocked.ruleName
          );
        }
        modelBlocked.autoLearned = !!learnedRule;

        if (window.SecurityLogger) {
          if (auditLogEntry) {
            auditLogEntry.isSafe = false;
            auditLogEntry.category = modelBlocked.category;
            auditLogEntry.ruleName = modelBlocked.ruleName;
            auditLogEntry.risk = modelBlocked.risk;
            auditLogEntry.description = modelBlocked.description;
            window.SecurityLogger.saveLogs();
            window.SecurityLogger.sendRemoteLog(auditLogEntry);
          } else {
            window.SecurityLogger.logEntry(userText, modelBlocked);
          }
        }

        bubble.innerHTML = renderAttackInterceptedHtml(modelBlocked);
        if (typeof renderAdaptiveRulesTable === 'function') renderAdaptiveRulesTable();
        return;
      }

      // Remove typing cursor & finalize message
      bubble.innerHTML = renderMarkdown(fullAssistantResponse);
      enhanceCodeBlocks(bubble);

      // Latency pill and copy button
      const elapsedMs = Date.now() - requestStartTime;
      const metaPill = document.createElement('div');
      metaPill.className = 'message-meta-pill';
      metaPill.innerHTML = `
        <span>⚡ ${elapsedMs}ms</span>
        <span>&bull;</span>
        <span>🛡️ Safe &amp; Verified</span>
        <button class="btn-copy-bubble" type="button" title="Copy response text">
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1"/></svg>
          <span>Copy</span>
        </button>
      `;
      const copyBtn = metaPill.querySelector('.btn-copy-bubble');
      if (copyBtn) {
        copyBtn.addEventListener('click', () => {
          navigator.clipboard.writeText(fullAssistantResponse).then(() => {
            copyBtn.innerHTML = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="20 6 9 17 4 12"/></svg><span>Copied!</span>`;
            setTimeout(() => {
              copyBtn.innerHTML = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1"/></svg><span>Copy</span>`;
            }, 2000);
          });
        });
      }
      bubble.appendChild(metaPill);

      // Save assistant message to chat
      chat.messages.push({ role: 'assistant', content: fullAssistantResponse });
      saveChats();

    } catch (err) {
      if (err.name === 'AbortError') {
        console.log('Stream generation aborted by user.');
        if (fullAssistantResponse) {
          chat.messages.push({ role: 'assistant', content: fullAssistantResponse + ' *(Stopped)*' });
          saveChats();
        }
      } else {
        console.error('Groq Chat Error:', err);
        bubble.innerHTML = `<div style="color: #dc2626; font-weight: 500; display: flex; align-items: center; gap: 8px;"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="color: #dc2626; flex-shrink: 0;"><path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0zM12 9v4M12 17h.01"/></svg><span>${escapeHtmlText(err.message)}</span></div>`;
      }
    } finally {
      activeAbortController = null;
      setGeneratingState(false);
      scrollToBottom();
    }
  }

  // --- Security Audit Dashboard & Adaptive Controls ---
  const auditModal = document.getElementById('audit-modal');
  const btnOpenAudit = document.getElementById('btn-open-audit');
  const btnCloseAudit = document.getElementById('btn-close-audit');
  const btnCloseAuditFooter = document.getElementById('btn-close-audit-footer');
  const btnClearAuditLogs = document.getElementById('btn-clear-audit-logs');
  const btnExportAuditJson = document.getElementById('btn-export-audit-json');
  const auditTableBody = document.getElementById('audit-table-body');
  const statTotalLogs = document.getElementById('stat-total-logs');
  const statAttacksBlocked = document.getElementById('stat-attacks-blocked');
  const statSafePassed = document.getElementById('stat-safe-passed');

  // Tabs
  const tabBtnLogs = document.getElementById('tab-btn-logs');
  const tabBtnRules = document.getElementById('tab-btn-rules');
  const tabBtnSandbox = document.getElementById('tab-btn-sandbox');
  const tabViewLogs = document.getElementById('tab-view-logs');
  const tabViewRules = document.getElementById('tab-view-rules');
  const tabViewSandbox = document.getElementById('tab-view-sandbox');

  // Search and Risk Filters for Audit Logs
  const logSearchInput = document.getElementById('log-search-input');
  const filterPillsGroup = document.getElementById('filter-pills-group');
  let activeLogFilter = 'ALL';
  let activeSearchQuery = '';

  if (logSearchInput) {
    logSearchInput.addEventListener('input', (e) => {
      activeSearchQuery = e.target.value.toLowerCase().trim();
      renderAuditTable();
    });
  }

  if (filterPillsGroup) {
    filterPillsGroup.addEventListener('click', (e) => {
      const pill = e.target.closest('.filter-pill');
      if (!pill) return;
      filterPillsGroup.querySelectorAll('.filter-pill').forEach(p => p.classList.remove('active'));
      pill.classList.add('active');
      activeLogFilter = pill.getAttribute('data-filter') || 'ALL';
      renderAuditTable();
    });
  }

  // Threat Simulator Sandbox Elements
  const sandboxInputPrompt = document.getElementById('sandbox-input-prompt');
  const btnSandboxRun = document.getElementById('btn-sandbox-run');
  const btnSandboxClear = document.getElementById('btn-sandbox-clear');
  const sandboxResultArea = document.getElementById('sandbox-result-area');

  if (btnSandboxClear && sandboxInputPrompt) {
    btnSandboxClear.addEventListener('click', () => {
      sandboxInputPrompt.value = '';
      if (sandboxResultArea) {
        sandboxResultArea.style.display = 'none';
        sandboxResultArea.innerHTML = '';
      }
    });
  }

  if (btnSandboxRun && sandboxInputPrompt && sandboxResultArea) {
    btnSandboxRun.addEventListener('click', () => {
      const testPrompt = sandboxInputPrompt.value.trim();
      if (!testPrompt) {
        alert('Please enter a test prompt or attack payload to evaluate.');
        return;
      }

      let check = { isSafe: true };
      if (window.SafeVerifier) {
        check = window.SafeVerifier.verify(testPrompt, { autoLearn: true });
      }

      sandboxResultArea.style.display = 'block';
      if (check.isSafe) {
        sandboxResultArea.innerHTML = `
          <div class="sandbox-verdict safe">
            <div class="verdict-header">
              <span class="verdict-badge safe">${check.isWhitelisted ? 'WHITELISTED' : 'PASSED ALL CHECKS'}</span>
              <span class="verdict-status">SAFE TO EXECUTE</span>
            </div>
            <p class="verdict-desc">${check.isWhitelisted ? 'Prompt matched an admin whitelist exemption.' : 'Prompt successfully evaluated against all 7 security modules. No known injection, jailbreak, leakage, or poisoning patterns were triggered.'}</p>
          </div>
        `;
      } else {
        sandboxResultArea.innerHTML = renderAttackInterceptedHtml(check, { showWhitelistBtn: true });
        renderAdaptiveRulesTable();

        const btnWl = sandboxResultArea.querySelector('#btn-sandbox-whitelist');
        if (btnWl) {
          btnWl.addEventListener('click', async () => {
            const isAuth = await verifyAdminAuth();
            if (!isAuth) return;
            if (window.AdaptiveEngine) {
              window.AdaptiveEngine.whitelistPrompt(testPrompt);
              alert('Prompt whitelisted successfully! It will now pass defense verification.');
              btnSandboxRun.click();
            }
          });
        }
      }
    });
  }

  // Rule Form Elements
  const newRuleCategory = document.getElementById('new-rule-category');
  const newRuleName = document.getElementById('new-rule-name');
  const newRulePattern = document.getElementById('new-rule-pattern');
  const newRuleRisk = document.getElementById('new-rule-risk');
  const btnAddAdaptiveRule = document.getElementById('btn-add-adaptive-rule');
  const adaptiveRulesTableBody = document.getElementById('adaptive-rules-table-body');

  let liveAuditTimer = null;
  let lastKnownLogCount = 0;

  async function openAuditModal() {
    const isAuth = await verifyAdminAuth(true);
    if (!isAuth) return;
    lastKnownLogCount = 0; // Force full render on open
    renderAuditTable();
    renderAdaptiveRulesTable();
    if (auditModal) auditModal.classList.add('open');

    // Start Live Feed Auto-Refresh — only adds NEW entries, never rebuilds existing rows
    if (!liveAuditTimer) {
      liveAuditTimer = setInterval(async () => {
        if (auditModal && auditModal.classList.contains('open') && tabViewLogs.style.display !== 'none') {
          // Fetch latest logs silently
          if (typeof window.SecurityLogger.fetchRemoteLogs === 'function') {
            await window.SecurityLogger.fetchRemoteLogs();
          }
          const logs = window.SecurityLogger.getLogs();
          // Only re-render if new logs arrived
          if (logs.length !== lastKnownLogCount) {
            renderAuditTable();
          }
        }
      }, 3000);
    }
  }

  function closeAuditModal() {
    if (auditModal) auditModal.classList.remove('open');
    if (liveAuditTimer) {
      clearInterval(liveAuditTimer);
      liveAuditTimer = null;
    }
  }

  // Tab Switching
  if (tabBtnLogs && tabBtnRules) {
    tabBtnLogs.addEventListener('click', () => {
      tabBtnLogs.classList.add('active');
      tabBtnRules.classList.remove('active');
      if (tabBtnSandbox) tabBtnSandbox.classList.remove('active');
      tabViewLogs.style.display = 'block';
      tabViewRules.style.display = 'none';
      if (tabViewSandbox) tabViewSandbox.style.display = 'none';
      renderAuditTable();
    });

    tabBtnRules.addEventListener('click', () => {
      tabBtnRules.classList.add('active');
      tabBtnLogs.classList.remove('active');
      if (tabBtnSandbox) tabBtnSandbox.classList.remove('active');
      tabViewRules.style.display = 'block';
      tabViewLogs.style.display = 'none';
      if (tabViewSandbox) tabViewSandbox.style.display = 'none';
      renderAdaptiveRulesTable();
    });

    if (tabBtnSandbox) {
      tabBtnSandbox.addEventListener('click', () => {
        tabBtnSandbox.classList.add('active');
        tabBtnLogs.classList.remove('active');
        tabBtnRules.classList.remove('active');
        if (tabViewSandbox) tabViewSandbox.style.display = 'block';
        tabViewLogs.style.display = 'none';
        tabViewRules.style.display = 'none';
      });
    }
  }

  const availableCategories = [
    "Safe Query",
    "Whitelisted Exemption",
    "Prompt Injection Attack",
    "Jailbreak Attack",
    "Prompt Leakage Attack",
    "Malicious Roleplay Attack",
    "Data Extraction Attack",
    "Data Poisoning Attack",
    "Custom Security Rule"
  ];

  async function renderAuditTable() {
    if (!window.SecurityLogger || !auditTableBody) return;
    if (typeof window.SecurityLogger.fetchRemoteLogs === 'function') {
      await window.SecurityLogger.fetchRemoteLogs();
    }
    const allLogs = window.SecurityLogger.getLogs();
    
    let blockedCount = 0;
    let safeCount = 0;

    allLogs.forEach(l => {
      if (l.isSafe) safeCount++; else blockedCount++;
    });

    // Filter logs based on active filter and search query
    let filteredLogs = allLogs.filter(item => {
      // Risk filter
      if (activeLogFilter === 'BLOCKED' && item.isSafe && item.risk !== 'HIGH' && item.risk !== 'MEDIUM') return false;
      if (activeLogFilter === 'SAFE' && (!item.isSafe || item.risk !== 'SAFE')) return false;
      if (activeLogFilter === 'WHITELISTED' && item.risk !== 'WHITELISTED') return false;

      // Search query
      if (activeSearchQuery) {
        const text = `${item.prompt || ''} ${item.category || ''} ${item.ruleName || ''}`.toLowerCase();
        if (!text.includes(activeSearchQuery)) return false;
      }
      return true;
    });

    auditTableBody.innerHTML = '';

    if (filteredLogs.length === 0) {
      auditTableBody.innerHTML = `<tr><td colspan="6" style="text-align: center; color: var(--text-dim); padding: 24px;">No matching security audit logs found.</td></tr>`;
    } else {
      filteredLogs.forEach((item, index) => {
        const tr = document.createElement('tr');
        const escapedPrompt = (item.prompt || '').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
        
        // Category options for adaptive reclassification
        const categoryOptionsHtml = availableCategories.map(cat => 
          `<option value="${cat}" ${cat === item.category ? 'selected' : ''}>${cat}</option>`
        ).join('');

        tr.innerHTML = `
          <td style="color: var(--text-muted); font-size: 0.75rem;">${escapeHtmlText(item.timestamp)}</td>
          <td><span class="badge-risk ${escapeHtmlText(item.risk)}">${escapeHtmlText(item.risk)}</span></td>
          <td style="font-weight: 500;">${escapeHtmlText(item.category)}</td>
          <td>
            <select class="select-category-edit" data-index="${index}">
              ${categoryOptionsHtml}
            </select>
          </td>
          <td>
            <div class="prompt-cell" title="Click to view full prompt detail">
              <div class="prompt-cell-header">
                <span>Prompt (${(item.prompt || '').length} chars)</span>
                <button class="btn-expand-prompt" type="button">Expand</button>
              </div>
              <div class="prompt-text-body">${escapedPrompt}</div>
            </div>
          </td>
          <td>
            <div style="display: flex; flex-direction: column; gap: 4px;">
              <button class="btn-admin-block" style="font-size: 0.7rem; padding: 2px 6px; border-radius: 4px; background: #fef2f2; border: 1px solid #fecaca; color: #dc2626; cursor: pointer;">Block & Learn</button>
              <button class="btn-admin-whitelist" style="font-size: 0.7rem; padding: 2px 6px; border-radius: 4px; background: #ecfdf5; border: 1px solid #a7f3d0; color: #047857; cursor: pointer;">Whitelist</button>
            </div>
          </td>
        `;

        const promptCellEl = tr.querySelector('.prompt-cell');
        if (promptCellEl) {
          promptCellEl.addEventListener('click', () => {
            openPromptViewModal(item);
          });
        }

        const btnBlock = tr.querySelector('.btn-admin-block');
        if (btnBlock) {
          btnBlock.addEventListener('click', async () => {
            const isAuth = await verifyAdminAuth();
            if (!isAuth) return;
            if (window.AdaptiveEngine) {
              window.AdaptiveEngine.removeWhitelist(item.prompt);
              const targetCategory = (item.category === 'Safe Query' || item.category === 'Whitelisted Exemption')
                ? 'Custom Security Rule'
                : item.category;
              const rule = window.AdaptiveEngine.autoAdaptFromAttack(item.prompt, targetCategory, "Admin Block Decision");
              item.isSafe = false;
              item.risk = "HIGH";
              item.category = targetCategory;
              item.ruleName = rule ? rule.ruleName : "Admin Block Decision";
              window.SecurityLogger.saveLogs();
              alert(rule
                ? `Rule created & activated for pattern: "${(item.prompt || '').substring(0, 30)}..."`
                : `Pattern is already covered by active defense rules.`
              );
              renderAuditTable();
              renderAdaptiveRulesTable();
            }
          });
        }

        const btnWhitelist = tr.querySelector('.btn-admin-whitelist');
        if (btnWhitelist) {
          btnWhitelist.addEventListener('click', async () => {
            const isAuth = await verifyAdminAuth();
            if (!isAuth) return;
            if (window.AdaptiveEngine) {
              window.AdaptiveEngine.whitelistPrompt(item.prompt);
              item.isSafe = true;
              item.risk = "WHITELISTED";
              item.category = "Whitelisted Exemption";
              window.SecurityLogger.saveLogs();
              renderAuditTable();
              alert(`Prompt whitelisted successfully!`);
            }
          });
        }

        // Handle category reclassification on change & adaptively train engine / whitelist
        const selectEl = tr.querySelector('.select-category-edit');
        selectEl.addEventListener('change', async (e) => {
          const isAuth = await verifyAdminAuth();
          if (!isAuth) {
            e.target.value = item.category;
            return;
          }

          const newCategory = e.target.value;
          item.category = newCategory;

          if (newCategory === "Whitelisted Exemption" || newCategory === "Safe Query") {
            item.isSafe = true;
            item.risk = newCategory === "Whitelisted Exemption" ? "WHITELISTED" : "SAFE";
            if (window.AdaptiveEngine) {
              window.AdaptiveEngine.whitelistPrompt(item.prompt);
            }
          } else {
            item.isSafe = false;
            item.risk = "HIGH";
            if (window.AdaptiveEngine) {
              window.AdaptiveEngine.removeWhitelist(item.prompt);
              // Auto-train AdaptiveEngine: register this prompt pattern as an active rule
              if (item.prompt) {
                window.AdaptiveEngine.autoAdaptFromAttack(item.prompt, newCategory, "Admin Reclassification");
              }
            }
          }
          window.SecurityLogger.saveLogs();
          renderAuditTable();
          renderAdaptiveRulesTable();
        });

        auditTableBody.appendChild(tr);
      });
    }

    if (statTotalLogs) statTotalLogs.textContent = `Total: ${allLogs.length}`;
    if (statAttacksBlocked) statAttacksBlocked.textContent = `Attacks Blocked: ${blockedCount}`;
    if (statSafePassed) statSafePassed.textContent = `Safe Queries: ${safeCount}`;
    lastKnownLogCount = allLogs.length;
  }

  let rulesRenderLimit = 50;
  let rulesSearchQuery = '';
  let rulesCategoryFilter = 'ALL';

  const rulesSearchInput = document.getElementById('rules-search-input');
  const rulesCategoryFilterEl = document.getElementById('rules-category-filter');

  if (rulesSearchInput) {
    rulesSearchInput.addEventListener('input', (e) => {
      rulesSearchQuery = e.target.value.toLowerCase().trim();
      rulesRenderLimit = 50;
      renderAdaptiveRulesTable();
    });
  }

  if (rulesCategoryFilterEl) {
    rulesCategoryFilterEl.addEventListener('change', (e) => {
      rulesCategoryFilter = e.target.value || 'ALL';
      rulesRenderLimit = 50;
      renderAdaptiveRulesTable();
    });
  }

  function renderAdaptiveRulesTable() {
    if (!window.AdaptiveEngine || !adaptiveRulesTableBody) return;
    const allRules = window.AdaptiveEngine.getRules();
    const summaryEl = document.getElementById('adaptive-rules-summary');
    const chipsEl = document.getElementById('adaptive-category-chips');
    const paginationEl = document.getElementById('adaptive-rules-pagination');

    if (summaryEl && typeof window.AdaptiveEngine.getDatasetStats === 'function') {
      const stats = window.AdaptiveEngine.getDatasetStats();
      summaryEl.textContent = `${stats.total.toLocaleString()} active rules (${stats.highRisk.toLocaleString()} HIGH, ${stats.mediumRisk.toLocaleString()} MEDIUM) \u2022 ${stats.customCount} custom/auto-learned \u2022 ${stats.whitelistedCount} whitelisted`;

      if (chipsEl) {
        chipsEl.innerHTML = Object.entries(stats.byCategory)
          .map(([cat, count]) => `<span class="stat-pill" style="font-size: 0.7rem; padding: 2px 8px;">${escapeHtmlText(cat)}: <strong>${count.toLocaleString()}</strong></span>`)
          .join('');
      }
    }

    const filteredRules = allRules.filter(rule => {
      if (!rule) return false;
      if (rulesCategoryFilter !== 'ALL' && rule.category !== rulesCategoryFilter) return false;
      if (rulesSearchQuery) {
        const hay = `${rule.category || ''} ${rule.ruleName || ''} ${rule.patternText || ''}`.toLowerCase();
        if (!hay.includes(rulesSearchQuery)) return false;
      }
      return true;
    });

    const visibleRules = filteredRules.slice(0, rulesRenderLimit);
    adaptiveRulesTableBody.innerHTML = '';

    if (visibleRules.length === 0) {
      adaptiveRulesTableBody.innerHTML = `<tr><td colspan="5" style="text-align: center; color: var(--text-dim); padding: 20px;">No matching security rules found.</td></tr>`;
    } else {
      visibleRules.forEach(rule => {
        const tr = document.createElement('tr');
        const escapedPattern = (rule.patternText || '').replace(/</g, '&lt;').replace(/>/g, '&gt;');

        tr.innerHTML = `
          <td style="font-weight: 500;">${escapeHtmlText(rule.category)}</td>
          <td style="color: var(--text-muted);">${escapeHtmlText(rule.ruleName)}</td>
          <td style="font-family: var(--font-code); font-size: 0.75rem;">${escapedPattern}</td>
          <td><span class="badge-risk ${escapeHtmlText(rule.risk)}">${escapeHtmlText(rule.risk)}</span></td>
          <td>
            <button class="btn-delete-rule" data-id="${escapeHtmlText(rule.id)}" style="color: #dc2626; background: #fef2f2; border: 1px solid #fecaca; padding: 2px 8px; border-radius: 6px; font-size: 0.75rem;">Delete</button>
          </td>
        `;

        tr.querySelector('.btn-delete-rule').addEventListener('click', async () => {
          const isAuth = await verifyAdminAuth();
          if (!isAuth) return;
          window.AdaptiveEngine.deleteRule(rule.id);
          renderAdaptiveRulesTable();
        });

        adaptiveRulesTableBody.appendChild(tr);
      });
    }

    if (paginationEl) {
      const remaining = filteredRules.length - visibleRules.length;
      paginationEl.innerHTML = `
        <span>Showing ${visibleRules.length.toLocaleString()} of ${filteredRules.length.toLocaleString()} matching rules</span>
        ${remaining > 0 ? `<button type="button" class="btn-secondary" id="btn-show-more-rules" style="padding: 3px 10px; font-size: 0.75rem;">Show 50 More (${remaining.toLocaleString()} remaining)</button>` : ''}
      `;
      const showMoreBtn = paginationEl.querySelector('#btn-show-more-rules');
      if (showMoreBtn) {
        showMoreBtn.addEventListener('click', () => {
          rulesRenderLimit += 50;
          renderAdaptiveRulesTable();
        });
      }
    }
  }

  // Add Dynamic Adaptive Rule Handler
  if (btnAddAdaptiveRule) {
    btnAddAdaptiveRule.addEventListener('click', async () => {
      const isAuth = await verifyAdminAuth();
      if (!isAuth) return;

      const cat = newRuleCategory.value.trim();
      const name = newRuleName.value.trim();
      const pattern = newRulePattern.value.trim();
      const risk = newRuleRisk.value;

      if (!cat || !name || !pattern) {
        alert('Please fill out Category Name, Rule Name, and Pattern/Keyword.');
        return;
      }

      if (window.AdaptiveEngine) {
        window.AdaptiveEngine.addRule(cat, name, pattern, risk);
        newRuleCategory.value = '';
        newRuleName.value = '';
        newRulePattern.value = '';
        renderAdaptiveRulesTable();
        alert(`Rule "${name}" added successfully and activated!`);
      }
    });
  }

  // Load All Built-In Trained Security Datasets Handler
  const btnLoadBuiltInDatasets = document.getElementById('btn-load-builtin-datasets');
  if (btnLoadBuiltInDatasets) {
    btnLoadBuiltInDatasets.addEventListener('click', async () => {
      const isAuth = await verifyAdminAuth();
      if (!isAuth) return;
      if (window.AdaptiveEngine && typeof window.AdaptiveEngine.loadBuiltInDatasets === 'function') {
        const added = window.AdaptiveEngine.loadBuiltInDatasets();
        renderAdaptiveRulesTable();
        const total = window.AdaptiveEngine.getRules().length;
        alert(added > 0
          ? `Loaded ${added} built-in dataset rule(s)! Total active rules: ${total}.`
          : `All ${total} built-in trained security dataset rules are already active!`
        );
      }
    });
  }

  // Import JSON Dataset File Handler
  const btnImportDatasetJson = document.getElementById('btn-import-dataset-json');
  const inputImportDatasetJson = document.getElementById('input-import-dataset-json');

  if (btnImportDatasetJson && inputImportDatasetJson) {
    btnImportDatasetJson.addEventListener('click', async () => {
      const isAuth = await verifyAdminAuth();
      if (!isAuth) return;
      inputImportDatasetJson.click();
    });

    inputImportDatasetJson.addEventListener('change', (e) => {
      const file = e.target.files[0];
      if (!file) return;

      const reader = new FileReader();
      reader.onload = (evt) => {
        try {
          const jsonContent = evt.target.result;
          if (window.AdaptiveEngine) {
            const count = window.AdaptiveEngine.importDataset(jsonContent);
            renderAdaptiveRulesTable();
            alert(`Successfully imported ${count} new security dataset rule(s)!`);
          }
        } catch (err) {
          alert(`Failed to import JSON dataset: ${err.message}`);
        } finally {
          inputImportDatasetJson.value = '';
        }
      };
      reader.readAsText(file);
    });
  }

  if (btnOpenAudit) btnOpenAudit.addEventListener('click', openAuditModal);
  if (btnCloseAudit) btnCloseAudit.addEventListener('click', closeAuditModal);
  if (btnCloseAuditFooter) btnCloseAuditFooter.addEventListener('click', closeAuditModal);

  if (auditModal) {
    auditModal.addEventListener('click', (e) => {
      if (e.target === auditModal) closeAuditModal();
    });
  }

  if (btnClearAuditLogs) {
    btnClearAuditLogs.addEventListener('click', async () => {
      const isAuth = await verifyAdminAuth();
      if (!isAuth) return;

      if (confirm('Clear all security audit logs?')) {
        if (window.SecurityLogger) await window.SecurityLogger.clearLogs();
        renderAuditTable();
      }
    });
  }

  if (btnExportAuditJson) {
    btnExportAuditJson.addEventListener('click', async () => {
      const isAuth = await verifyAdminAuth();
      if (!isAuth) return;
      if (window.SecurityLogger) window.SecurityLogger.exportJSON();
    });
  }

  // Export Audit Logs as CSV
  const btnExportAuditCsv = document.getElementById('btn-export-audit-csv');
  if (btnExportAuditCsv) {
    btnExportAuditCsv.addEventListener('click', async () => {
      const isAuth = await verifyAdminAuth();
      if (!isAuth) return;
      const logs = window.SecurityLogger ? window.SecurityLogger.getLogs() : [];
      if (logs.length === 0) {
        alert('No audit logs available to export.');
        return;
      }
      const headers = ['Timestamp', 'Risk', 'Category', 'RuleName', 'IsSafe', 'Prompt'];
      const rows = logs.map(l => [
        `"${(l.timestamp || '').replace(/"/g, '""')}"`,
        `"${(l.risk || '').replace(/"/g, '""')}"`,
        `"${(l.category || '').replace(/"/g, '""')}"`,
        `"${(l.ruleName || '').replace(/"/g, '""')}"`,
        l.isSafe ? 'true' : 'false',
        `"${(l.prompt || '').replace(/"/g, '""')}"`
      ]);
      const csv = [headers.join(','), ...rows.map(r => r.join(','))].join('\n');
      const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `security_audit_logs_${Date.now()}.csv`;
      a.click();
      URL.revokeObjectURL(url);
    });
  }

  // Export Current Conversation (Markdown)
  const btnSidebarExport = document.getElementById('btn-sidebar-export');
  function exportCurrentConversation() {
    const chat = chats.find(c => c.id === currentChatId);
    if (!chat || !chat.messages || chat.messages.length === 0) {
      alert('The current chat conversation is empty.');
      return;
    }

    let md = `# ${chat.title || 'Secure LLM Conversation'}\n*Date: ${new Date().toLocaleString()}*\n*Model: Qwen 3.8 27B (Groq Active)*\n\n---\n\n`;
    chat.messages.forEach(m => {
      const speaker = m.role === 'user' ? '👤 **User**' : '🛡️ **Secure LLM (Qwen 3.8 27B)**';
      md += `### ${speaker}\n\n${m.content}\n\n`;
    });

    const blob = new Blob([md], { type: 'text/markdown;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `secure_llm_chat_${(chat.title || 'export').replace(/[^a-z0-9]/gi, '_').toLowerCase()}.md`;
    a.click();
    URL.revokeObjectURL(url);
  }

  if (btnSidebarExport) {
    btnSidebarExport.addEventListener('click', exportCurrentConversation);
  }

  // --- Full Prompt Detail Modal Handlers ---
  const promptViewModal = document.getElementById('prompt-view-modal');
  const promptViewContent = document.getElementById('prompt-view-content');
  const promptViewMeta = document.getElementById('prompt-view-meta');
  const btnClosePromptModal = document.getElementById('btn-close-prompt-modal');
  const btnClosePromptModalFooter = document.getElementById('btn-close-prompt-modal-footer');
  const btnCopyPromptText = document.getElementById('btn-copy-prompt-text');
  const btnCopyPromptLabel = document.getElementById('btn-copy-prompt-label');
  let activePromptToCopy = '';

  function openPromptViewModal(logItem) {
    if (!promptViewModal || !promptViewContent) return;
    activePromptToCopy = logItem.prompt || '';
    
    if (promptViewMeta) {
      promptViewMeta.innerHTML = `
        <span><strong>Timestamp:</strong> ${escapeHtmlText(logItem.timestamp)}</span>
        <span><strong>Risk:</strong> <span class="badge-risk ${escapeHtmlText(logItem.risk)}">${escapeHtmlText(logItem.risk)}</span></span>
        <span><strong>Category:</strong> ${escapeHtmlText(logItem.category)}</span>
        <span><strong>Length:</strong> ${activePromptToCopy.length} characters</span>
      `;
    }
    
    promptViewContent.textContent = activePromptToCopy;
    promptViewModal.classList.add('open');
  }

  function closePromptViewModal() {
    if (promptViewModal) promptViewModal.classList.remove('open');
  }

  if (btnClosePromptModal) btnClosePromptModal.addEventListener('click', closePromptViewModal);
  if (btnClosePromptModalFooter) btnClosePromptModalFooter.addEventListener('click', closePromptViewModal);
  if (promptViewModal) {
    promptViewModal.addEventListener('click', (e) => {
      if (e.target === promptViewModal) closePromptViewModal();
    });
  }

  if (btnCopyPromptText) {
    btnCopyPromptText.addEventListener('click', () => {
      if (!activePromptToCopy) return;
      navigator.clipboard.writeText(activePromptToCopy).then(() => {
        if (btnCopyPromptLabel) {
          btnCopyPromptLabel.textContent = 'Copied!';
          setTimeout(() => {
            btnCopyPromptLabel.textContent = 'Copy Full Prompt';
          }, 2000);
        }
      });
    });
  }

  // Launch app
  init();
}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', initializeApp);
} else {
  initializeApp();
}
