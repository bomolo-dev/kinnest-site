import { STRINGS } from './verify-strings.js';
import {
  checkCode,
  checkFile,
  formatIssuedAt,
  handleCodePath,
  normalizeCode,
} from './verify-core.js';

function applyTemplate(template, vars) {
  return template.replace(/\{(\w+)\}/g, (_, key) =>
    vars[key] !== undefined && vars[key] !== null ? String(vars[key]) : '',
  );
}

function renderResult(box, badgeEl, textEl, statusClass, badgeText, message) {
  box.hidden = false;
  box.classList.remove('is-match', 'is-no-match', 'is-error');
  if (statusClass) box.classList.add(statusClass);
  badgeEl.textContent = badgeText;
  textEl.textContent = message;
}

export function initVerifyPage({ isCodeLanding = false } = {}) {
  const titleEl = document.getElementById('verify-title');
  const introEl = document.getElementById('verify-intro');
  const dropzone = document.getElementById('verify-dropzone');
  const dropLabelEl = document.getElementById('verify-drop-label');
  const chooseBtn = document.getElementById('verify-choose-btn');
  const fileInput = document.getElementById('verify-file-input');
  const codePromptEl = document.getElementById('verify-code-prompt');
  const codeForm = document.getElementById('verify-code-form');
  const codeInput = document.getElementById('verify-code-input');
  const checkBtn = document.getElementById('verify-check-btn');
  const resultBox = document.getElementById('verify-result');
  const resultBadge = document.getElementById('verify-result-badge');
  const resultText = document.getElementById('verify-result-text');
  const footerNoteEl = document.getElementById('verify-footer-note');

  if (!resultBox || !fileInput || !codeForm) return;

  if (titleEl) titleEl.textContent = STRINGS.title;
  if (introEl) introEl.textContent = STRINGS.intro;
  if (dropLabelEl) dropLabelEl.textContent = STRINGS.dropzoneLabel;
  if (chooseBtn) chooseBtn.textContent = STRINGS.chooseFileButton;
  if (codePromptEl) codePromptEl.textContent = STRINGS.codePrompt;
  if (codeInput) codeInput.placeholder = STRINGS.codeInputPlaceholder;
  if (checkBtn) checkBtn.textContent = STRINGS.checkCodeButton;
  if (footerNoteEl) footerNoteEl.textContent = STRINGS.footerNote;

  function showFileResult(res) {
    if (res.kind === 'match') {
      const issuedAt = formatIssuedAt(res.issuedAt);
      const hasPages = typeof res.pages === 'number' && Number.isFinite(res.pages);
      const msg = applyTemplate(
        hasPages ? STRINGS.fileMatch : STRINGS.fileMatchNoPages,
        {
          issuedAt,
          code: res.code || '',
          pages: hasPages ? res.pages : '',
        },
      );
      renderResult(resultBox, resultBadge, resultText, 'is-match', STRINGS.matchBadge, msg);
    } else if (res.kind === 'no-match' || res.kind === 'bad-input') {
      renderResult(
        resultBox,
        resultBadge,
        resultText,
        'is-no-match',
        STRINGS.noMatchBadge,
        STRINGS.fileNoMatch,
      );
    } else if (res.kind === 'rate-limited') {
      renderResult(
        resultBox,
        resultBadge,
        resultText,
        'is-error',
        STRINGS.errorBadge,
        STRINGS.rateLimited,
      );
    } else if (res.kind === 'too-large') {
      renderResult(
        resultBox,
        resultBadge,
        resultText,
        'is-error',
        STRINGS.errorBadge,
        STRINGS.tooLarge,
      );
    } else if (res.kind === 'unreadable') {
      renderResult(
        resultBox,
        resultBadge,
        resultText,
        'is-error',
        STRINGS.errorBadge,
        STRINGS.unreadable,
      );
    } else {
      renderResult(
        resultBox,
        resultBadge,
        resultText,
        'is-error',
        STRINGS.errorBadge,
        STRINGS.error,
      );
    }
  }

  function showCodeResult(res) {
    if (res.kind === 'match') {
      const issuedAt = formatIssuedAt(res.issuedAt);
      const msg = applyTemplate(STRINGS.codeMatch, {
        issuedAt,
        code: res.code || '',
      });
      renderResult(resultBox, resultBadge, resultText, 'is-match', STRINGS.matchBadge, msg);
    } else if (res.kind === 'no-match' || res.kind === 'bad-input') {
      renderResult(
        resultBox,
        resultBadge,
        resultText,
        'is-no-match',
        STRINGS.noMatchBadge,
        STRINGS.codeNoMatch,
      );
    } else if (res.kind === 'rate-limited') {
      renderResult(
        resultBox,
        resultBadge,
        resultText,
        'is-error',
        STRINGS.errorBadge,
        STRINGS.rateLimited,
      );
    } else {
      renderResult(
        resultBox,
        resultBadge,
        resultText,
        'is-error',
        STRINGS.errorBadge,
        STRINGS.error,
      );
    }
  }

  async function runFileCheck(file) {
    if (!file) return;
    renderResult(resultBox, resultBadge, resultText, '', STRINGS.checkingFile, '');
    const res = await checkFile(file);
    showFileResult(res);
  }

  if (chooseBtn) {
    chooseBtn.addEventListener('click', () => fileInput.click());
  }

  fileInput.addEventListener('change', () => {
    const file = fileInput.files && fileInput.files[0];
    if (file) runFileCheck(file);
  });

  if (dropzone) {
    dropzone.addEventListener('dragover', (e) => {
      e.preventDefault();
      dropzone.classList.add('is-dragover');
    });
    dropzone.addEventListener('dragleave', () => {
      dropzone.classList.remove('is-dragover');
    });
    dropzone.addEventListener('drop', (e) => {
      e.preventDefault();
      dropzone.classList.remove('is-dragover');
      const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      if (file) runFileCheck(file);
    });
  }

  codeForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (checkBtn) checkBtn.disabled = true;
    renderResult(resultBox, resultBadge, resultText, '', STRINGS.checkingCode, '');
    try {
      const res = await checkCode(codeInput.value);
      showCodeResult(res);
    } finally {
      if (checkBtn) checkBtn.disabled = false;
    }
  });

  if (isCodeLanding) {
    const normalized = normalizeCode(window.location.pathname);
    if (codeInput) {
      codeInput.value = normalized || window.location.pathname.replace(/^\/v\//i, '').replace(/\/$/, '');
    }
    renderResult(resultBox, resultBadge, resultText, '', STRINGS.checkingCode, '');
    handleCodePath(window.location.pathname).then(showCodeResult);
  }
}

if (typeof document !== 'undefined' && document.body?.dataset?.verifyAuto === 'true') {
  initVerifyPage({ isCodeLanding: false });
}
