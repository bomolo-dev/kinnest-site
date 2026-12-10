import { initVerifyPage } from './verify-page.js';

const path = window.location.pathname || '';
const joinMatch = path.match(/^\/(?:join|invite)\/([A-Za-z0-9_-]{4,64})\/?$/);
const codeMatch = path.match(/^\/v\/[^/?#]+\/?$/i);

if (codeMatch) {
  document.title = 'Check a KinNest record | KinNest';
  document.body.classList.add('verify-page');
  const verifySection = document.getElementById('verify-section');
  if (verifySection) verifySection.classList.remove('is-hidden');
  initVerifyPage({ isCodeLanding: true });
} else if (joinMatch) {
  const code = joinMatch[1].toUpperCase();
  const codeEl = document.getElementById('c');
  const joinEl = document.getElementById('join');
  const copyBtn = document.getElementById('copy');
  if (codeEl) codeEl.textContent = code;
  if (joinEl) joinEl.classList.remove('is-hidden');
  document.title = 'Join a family | KinNest';
  if (copyBtn) {
    copyBtn.addEventListener('click', () => {
      try {
        navigator.clipboard.writeText(code);
        copyBtn.textContent = 'Copied';
      } catch {}
    });
  }
} else {
  const nfEl = document.getElementById('nf');
  if (nfEl) nfEl.classList.remove('is-hidden');
}
