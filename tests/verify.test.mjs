import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

const {
  ENDPOINT_URL,
  MAX_FILE_BYTES,
  sha256Hex,
  normalizeCode,
  checkFile,
  checkCode,
  handleCodePath,
} = await import('../assets/verify-core.js');

const { STRINGS } = await import('../assets/verify-strings.js');

function makeFakeFile(bytes, { name = 'record.pdf', sizeOverride = null, failRead = false } = {}) {
  const buf = bytes instanceof Uint8Array ? bytes : new TextEncoder().encode(bytes);
  return {
    name,
    size: sizeOverride ?? buf.byteLength,
    async arrayBuffer() {
      if (failRead) throw new Error('Disk read error');
      return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
    },
  };
}

test('1. sha256Hex matches known answers for "abc" and empty input', async () => {
  const abcBytes = new TextEncoder().encode('abc');
  const abcHash = await sha256Hex(abcBytes.buffer);
  assert.equal(
    abcHash,
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
  );

  const emptyHash = await sha256Hex(new ArrayBuffer(0));
  assert.equal(
    emptyHash,
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
  );
});

test('2. checkFile sends only {sha256} under 200 chars to exact URL via POST', async () => {
  let capturedUrl = null;
  let capturedInit = null;
  const file = makeFakeFile('abc', { name: 'secret-family-name-test.pdf' });

  const res = await checkFile(file, async (url, init) => {
    capturedUrl = url;
    capturedInit = init;
    return {
      status: 200,
      async json() {
        return { match: false };
      },
    };
  });

  assert.equal(res.kind, 'no-match');
  assert.equal(
    capturedUrl,
    'https://jwtkwlztbxbsaunwibbr.supabase.co/functions/v1/export-check',
  );
  assert.equal(capturedUrl, ENDPOINT_URL);
  assert.equal(capturedInit.method, 'POST');
  assert.equal(capturedInit.headers['Content-Type'], 'application/json');
  assert.ok(capturedInit.body.length < 200);
  const parsed = JSON.parse(capturedInit.body);
  assert.deepEqual(parsed, {
    sha256: 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
  });
});

test('3. Two different files give different hashes; same bytes with different filename give same hash', async () => {
  const f1 = makeFakeFile('file-one', { name: 'a.pdf' });
  const f2 = makeFakeFile('file-two', { name: 'a.pdf' });
  const f3 = makeFakeFile('file-one', { name: 'completely-different-name.pdf' });

  const h1 = await sha256Hex(await f1.arrayBuffer());
  const h2 = await sha256Hex(await f2.arrayBuffer());
  const h3 = await sha256Hex(await f3.arrayBuffer());

  assert.notEqual(h1, h2);
  assert.equal(h1, h3);
});

test('4. normalizeCode accepts formatted/spaced/URL codes and rejects invalid length or 0/O/1/I/L', () => {
  assert.equal(normalizeCode('pkb4 jxff-pnhp 5spy'), 'PKB4-JXFF-PNHP-5SPY');
  assert.equal(
    normalizeCode('https://kinnest.iphenna.com/v/pkb4-jxff-pnhp-5spy'),
    'PKB4-JXFF-PNHP-5SPY',
  );
  assert.equal(normalizeCode(''), null);
  assert.equal(normalizeCode('   '), null);
  assert.equal(normalizeCode('PKB4-JXFF-PNHP-5SP'), null); // too short
  assert.equal(normalizeCode('PKB4-JXFF-PNHP-5SPYX'), null); // too long
  for (const bad of ['0', 'O', '1', 'I', 'L']) {
    assert.equal(normalizeCode(`PKB4-JXFF-PNHP-5SP${bad}`), null);
  }
});

test('5. Response mapping covers 200 match, 200 match without pages, 200 no-match, 429, 400, 500, and network error', async () => {
  const file = makeFakeFile('abc');

  const mWithPages = await checkFile(file, async () => ({
    status: 200,
    async json() {
      return {
        match: true,
        issuedAt: '2026-12-09T20:33:00Z',
        code: 'PKB4-JXFF-PNHP-5SPY',
        pages: 5,
      };
    },
  }));
  assert.deepEqual(mWithPages, {
    kind: 'match',
    issuedAt: '2026-12-09T20:33:00Z',
    code: 'PKB4-JXFF-PNHP-5SPY',
    pages: 5,
  });

  const mNoPages = await checkCode('PKB4-JXFF-PNHP-5SPY', async () => ({
    status: 200,
    async json() {
      return {
        match: true,
        issuedAt: '2026-12-09T20:33:00Z',
        code: 'PKB4-JXFF-PNHP-5SPY',
      };
    },
  }));
  assert.deepEqual(mNoPages, {
    kind: 'match',
    issuedAt: '2026-12-09T20:33:00Z',
    code: 'PKB4-JXFF-PNHP-5SPY',
    pages: undefined,
  });

  const noMatch = await checkFile(file, async () => ({
    status: 200,
    async json() {
      return { match: false };
    },
  }));
  assert.deepEqual(noMatch, { kind: 'no-match' });

  const rateLimited = await checkFile(file, async () => ({ status: 429 }));
  assert.deepEqual(rateLimited, { kind: 'rate-limited' });

  const badInput = await checkFile(file, async () => ({ status: 400 }));
  assert.deepEqual(badInput, { kind: 'bad-input' });

  const serverErr = await checkFile(file, async () => ({ status: 500 }));
  assert.deepEqual(serverErr, { kind: 'error' });

  const netErr = await checkFile(file, async () => {
    throw new Error('ECONNREFUSED');
  });
  assert.deepEqual(netErr, { kind: 'error' });
});

test('6. File over 100 MB returns too-large before reading and never calls fetch', async () => {
  let fetchCalled = false;
  let readCalled = false;
  const hugeFile = {
    name: 'huge.pdf',
    size: MAX_FILE_BYTES + 1,
    async arrayBuffer() {
      readCalled = true;
      return new ArrayBuffer(0);
    },
  };

  const res = await checkFile(hugeFile, async () => {
    fetchCalled = true;
    return { status: 200, async json() { return { match: false }; } };
  });

  assert.deepEqual(res, { kind: 'too-large' });
  assert.equal(readCalled, false);
  assert.equal(fetchCalled, false);
});

test('7. Malformed code on /v/ path never calls fetch and yields code-no-match', async () => {
  let fetchCalled = false;
  const res = await handleCodePath('/v/NOT-A-VALID-CODE-0OIL', async () => {
    fetchCalled = true;
    return { status: 200, async json() { return { match: true }; } };
  });

  assert.equal(fetchCalled, false);
  assert.deepEqual(res, { kind: 'no-match' });
});

test('8. Strings file and both pages contain none of the five forbidden words', () => {
  const forbidden = [
    /\bverified\b/i,
    /\bauthentic\b/i,
    /\btamper\w*/i,
    /\bcertified\b/i,
    /\bexact contents\b/i,
  ];
  const filesToScan = [
    path.join(rootDir, 'assets', 'verify-strings.js'),
    path.join(rootDir, 'verify', 'index.html'),
    path.join(rootDir, '404.html'),
  ];

  assert.ok(STRINGS.title.length > 0);
  for (const filePath of filesToScan) {
    const content = fs.readFileSync(filePath, 'utf8');
    for (const pattern of forbidden) {
      assert.equal(
        pattern.test(content),
        false,
        `Forbidden pattern ${pattern} matched in ${filePath}`,
      );
    }
  }
});

test('9. Invite Copy code button rule is in verify.css and 404.html has no inline style', () => {
  const css = fs.readFileSync(path.join(rootDir, 'assets', 'verify.css'), 'utf8');
  const html404 = fs.readFileSync(path.join(rootDir, '404.html'), 'utf8');

  assert.equal(/style\s*=/i.test(html404), false, '404.html must not contain inline style=');
  const copyRuleMatch = css.match(/#copy\s*\{([^}]*)\}/);
  assert.ok(copyRuleMatch, 'assets/verify.css must contain a #copy rule');
  const ruleBody = copyRuleMatch[1];
  assert.match(ruleBody, /border\s*:\s*0\s*;/);
  assert.match(ruleBody, /cursor\s*:\s*pointer\s*;/);
});

test('10. No old indigo/coral palette hex values remain in any html, css, or js file', () => {
  const oldHexes = ['#3b3f8f', '#f2736b', '#3fb8a8', '#1f2144', '#faf9fc', '#1d1f3b', '#2c3070', '#f1f0fa', '#fff0ee', '#e8f7f4', '#14152b', '#1c1e3a', '#2c2f55', '#5d6080', '#e6e5ef', '#9aa0ff', '#2a2e66'];
  const hits = [];

  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (['.git', 'node_modules', '_probe', '_incoming_shots', 'tests'].includes(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (/\.(html|css|js)$/i.test(entry.name)) {
        const lower = fs.readFileSync(full, 'utf8').toLowerCase();
        for (const hex of oldHexes) {
          if (lower.includes(hex)) {
            hits.push(`${path.relative(rootDir, full)}: ${hex}`);
          }
        }
      }
    }
  }
  walk(rootDir);
  assert.deepEqual(hits, [], `Old palette hex values remain:\n${hits.join('\n')}`);
});

test('11. All seven refreshed screenshot webp files exist with width 600 and height 1236', () => {
  const expected = [
    'today-phone.webp',
    'schedule.webp',
    'request.webp',
    'calendar.webp',
    'expenses.webp',
    'plan.webp',
    'messages.webp',
  ];

  function readWebpSize(filePath) {
    const buf = fs.readFileSync(filePath);
    assert.equal(buf.toString('ascii', 0, 4), 'RIFF', `${filePath} is not a valid WebP RIFF file`);
    assert.equal(buf.toString('ascii', 8, 12), 'WEBP', `${filePath} is not a valid WebP file`);
    const chunk = buf.toString('ascii', 12, 16);
    if (chunk === 'VP8X') {
      const w = 1 + buf.readUIntLE(24, 3);
      const h = 1 + buf.readUIntLE(27, 3);
      return { width: w, height: h };
    }
    if (chunk === 'VP8 ') {
      const w = buf.readUInt16LE(26) & 0x3fff;
      const h = buf.readUInt16LE(28) & 0x3fff;
      return { width: w, height: h };
    }
    if (chunk === 'VP8L') {
      const bits = buf.readUInt32LE(21);
      const w = (bits & 0x3fff) + 1;
      const h = ((bits >> 14) & 0x3fff) + 1;
      return { width: w, height: h };
    }
    throw new Error(`Unsupported WebP chunk ${chunk} in ${filePath}`);
  }

  for (const name of expected) {
    const p = path.join(rootDir, 'assets', 'shots', name);
    assert.equal(fs.existsSync(p), true, `Missing ${p}`);
    const sz = readWebpSize(p);
    assert.equal(sz.width, 600, `${name} width must be 600, got ${sz.width}`);
    assert.equal(sz.height, 1236, `${name} height must be 1236, got ${sz.height}`);
  }
});

test('12. index.html contains the three updated copy lines and Google Play link', () => {
  const html = fs.readFileSync(path.join(rootDir, 'index.html'), 'utf8');

  assert.equal(html.includes('7-7, 2-2-3, weekends, or your own pattern'), false);
  assert.equal(html.includes('Alternating weeks, 2-2-3, 2-2-5-5, or your own pattern'), true);

  assert.equal(html.includes('Reminders before a schedule ends'), false);
  assert.equal(html.includes('Handoff reminders'), true);

  assert.equal(html.includes('Coming soon to Google Play and the App Store'), false);
  assert.equal(html.includes('Set up your parenting plan and share it with your attorney if necessary.'), true);
  assert.equal(html.includes('rel="noopener"'), true);
});

test('13. get/index.html has PLAY_LIVE true, active Play URL with rel=noopener', () => {
  const getHtml = fs.readFileSync(path.join(rootDir, 'get', 'index.html'), 'utf8');
  assert.match(getHtml, /const\s+PLAY_LIVE\s*=\s*true\s*;/);
  assert.equal(
    getHtml.includes('https://play.google.com/store/apps/details?id=com.iphenna.kinnest'),
    true,
  );
  assert.equal(getHtml.includes('Google Play &bull; Coming soon'), false);
  assert.equal(getHtml.includes('rel="noopener"'), true);
});

test('14. Neither index.html nor get/index.html says Android is coming soon', () => {
  for (const rel of ['index.html', 'get/index.html']) {
    const html = fs.readFileSync(path.join(rootDir, rel), 'utf8');
    assert.equal(
      /coming soon for android/i.test(html),
      false,
      `${rel} must not say "coming soon for Android"`,
    );
    assert.equal(
      /google play[^<.]{0,20}coming soon/i.test(html),
      false,
      `${rel} must not say Google Play is coming soon`,
    );
  }
});

test('15. Bottom CTA banner button reads "Tell me when the iPhone app launches"', () => {
  const html = fs.readFileSync(path.join(rootDir, 'index.html'), 'utf8');
  assert.equal(html.includes('Tell me when it launches'), false);
  assert.equal(html.includes('Tell me when the iPhone app launches'), true);
});

test('16. Official badge files exist under assets/badges/ matching exact source SHA-256 hashes', () => {
  const expected = {
    'google-play-badge.png': 'a7dbeba4623dd255798dd1159e543cdbeeb9e43faa6db7f859b0f9ed3699932c',
    'apple-app-store-badge.svg': 'a26fc5b38380272c92e9019a2eb8b45542a66814b3e2b203772db8904b9fb99f',
  };
  for (const [name, hash] of Object.entries(expected)) {
    const p = path.join(rootDir, 'assets', 'badges', name);
    assert.equal(fs.existsSync(p), true, `Missing ${p}`);
    const actual = crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
    assert.equal(actual, hash, `${name} SHA-256 mismatch`);
  }
});

test('17. get/index.html and index.html contain the official Google Play badge linking to Play URL', () => {
  const playUrl = 'https://play.google.com/store/apps/details?id=com.iphenna.kinnest';
  const badgeRe = new RegExp(
    `<a[^>]*href="${playUrl.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"[^>]*rel="noopener"[^>]*>\\s*<img[^>]*src="/assets/badges/google-play-badge\\.png"[^>]*alt="Get it on Google Play"[^>]*>\\s*</a>`,
  );
  for (const rel of ['get/index.html', 'index.html']) {
    const html = fs.readFileSync(path.join(rootDir, rel), 'utf8');
    assert.match(html, badgeRe, `${rel} must contain the Play badge image link with rel="noopener"`);
  }
});

test('18. get/index.html script does not overwrite btn-play text content', () => {
  const html = fs.readFileSync(path.join(rootDir, 'get', 'index.html'), 'utf8');
  assert.equal(/playBtn\.(textContent|innerText|innerHTML)\s*=/.test(html), false);
});

test('19. apple-app-store-badge.svg is not referenced anywhere and App Store sign has no apple.com href', () => {
  const hits = [];
  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (['.git', 'node_modules', '_probe', '_incoming_shots', 'tests'].includes(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (/\.(html|css|js)$/i.test(entry.name)) {
        const txt = fs.readFileSync(full, 'utf8');
        if (txt.includes('apple-app-store-badge.svg')) {
          hits.push(path.relative(rootDir, full));
        }
      }
    }
  }
  walk(rootDir);
  assert.deepEqual(hits, [], `Apple badge must not be referenced: ${hits.join(', ')}`);

  const getHtml = fs.readFileSync(path.join(rootDir, 'get', 'index.html'), 'utf8');
  assert.equal(/id="btn-apple"[^>]*href="[^"]*apple\.com/i.test(getHtml), false);
  assert.equal(/id="btn-apple"[^>]*href=/i.test(getHtml), false, 'App Store sign must be a non-link (no href)');
});

test('20. Bottom CTA banner puts Play badge and App Store Coming soon sign side by side in a flex row with small notify link below', () => {
  const css = fs.readFileSync(path.join(rootDir, 'assets', 'home.css'), 'utf8');
  const html = fs.readFileSync(path.join(rootDir, 'index.html'), 'utf8');

  const actionsMatch = css.match(/\.cta-actions\s*\{([^}]*)\}/);
  assert.ok(actionsMatch, 'assets/home.css must define .cta-actions');
  const actionsBody = actionsMatch[1];
  assert.match(actionsBody, /display\s*:\s*flex/);
  assert.match(actionsBody, /justify-content\s*:\s*center/);
  assert.match(actionsBody, /align-items\s*:\s*center/);
  assert.match(actionsBody, /gap\s*:\s*16px/);
  assert.match(actionsBody, /flex-wrap\s*:\s*wrap/);

  const bannerMatch = html.match(/<section class="cta-band"[^>]*>([\s\S]*?)<\/section>/);
  assert.ok(bannerMatch, 'index.html must contain .cta-band');
  const banner = bannerMatch[1];

  const wrapperRe = /<div class="cta-actions">[\s\S]*?<img[^>]*src="\/assets\/badges\/google-play-badge\.png"[\s\S]*?<span[^>]*aria-disabled="true"[^>]*>App Store\s*&bull;\s*Coming soon<\/span>[\s\S]*?<\/div>/;
  assert.match(banner, wrapperRe, 'index.html .cta-actions must wrap Play badge and App Store Coming soon sign in order');
  assert.equal(/class="btn"[^>]*>[^<]*Tell me when the iPhone app launches/i.test(banner), false, 'banner must not contain the white .btn pill');
  assert.match(
    banner,
    /<a[^>]*class="cta-notify"[^>]*href="mailto:kinnest@iphenna\.com\?subject=KinNest%20launch%20news"[^>]*>Tell me when the iPhone app launches<\/a>/,
    'banner must contain small .cta-notify mailto link',
  );
  assert.match(banner, /<span class="nowrap">co-parenting<\/span>/, 'heading must wrap co-parenting in .nowrap span');
  assert.match(css, /\.nowrap\s*\{[^}]*white-space\s*:\s*nowrap/, 'assets/home.css must define .nowrap with white-space:nowrap');
});

test('21. index.html and get/index.html footers contain Follow us icon links with exact URLs, rel, aria-label, inline svg, and no visible text labels', () => {
  const socials = [
    { label: 'X', aria: 'KinNest on X', url: 'https://x.com/KinNestApp' },
    { label: 'Instagram', aria: 'KinNest on Instagram', url: 'https://www.instagram.com/kinnestapp/' },
    { label: 'Facebook', aria: 'KinNest on Facebook', url: 'https://www.facebook.com/profile.php?id=61596038882101' },
    { label: 'TikTok', aria: 'KinNest on TikTok', url: 'https://www.tiktok.com/@kinnestapp' },
    { label: 'LinkedIn', aria: 'KinNest on LinkedIn', url: 'https://www.linkedin.com/showcase/kinnest-app/' },
  ];

  for (const rel of ['index.html', 'get/index.html']) {
    const html = fs.readFileSync(path.join(rootDir, rel), 'utf8');
    const rowMatch = html.match(/<div class="foot-social">([\s\S]*?)<\/div>/);
    assert.ok(rowMatch, `${rel} footer must contain .foot-social`);
    const rowHtml = rowMatch[1];
    assert.equal(rowHtml.includes('Follow us'), true, `${rel} .foot-social must contain "Follow us"`);

    const links = [...rowHtml.matchAll(/<a\s+([^>]*)>([\s\S]*?)<\/a>/g)];
    assert.equal(links.length, 5, `${rel} .foot-social must contain exactly 5 links`);

    socials.forEach((s, i) => {
      const attrs = links[i][1];
      const inner = links[i][2];
      assert.equal(attrs.includes(`href="${s.url}"`), true, `${rel} link ${i} must have exact href ${s.url}`);
      assert.equal(attrs.includes('target="_blank"'), true, `${rel} ${s.label} must have target="_blank"`);
      const relMatch = attrs.match(/rel="([^"]*)"/);
      assert.ok(relMatch, `${rel} ${s.label} must have rel attribute`);
      const relTokens = relMatch[1].split(/\s+/);
      assert.equal(relTokens.includes('noopener'), true, `${rel} ${s.label} rel must include "noopener"`);
      assert.equal(relTokens.includes('me'), true, `${rel} ${s.label} rel must include "me"`);
      assert.equal(attrs.includes(`aria-label="${s.aria}"`), true, `${rel} ${s.label} must have aria-label="${s.aria}"`);
      assert.match(inner, /^\s*<svg\b[^>]*viewBox="0 0 16 16"[^>]*>[\s\S]*?<\/svg>\s*$/, `${rel} ${s.label} must contain only an inline <svg viewBox="0 0 16 16">`);
      assert.equal(inner.includes('fill="currentColor"'), true, `${rel} ${s.label} svg must have fill="currentColor"`);
      assert.equal(inner.includes('aria-hidden="true"'), true, `${rel} ${s.label} svg must have aria-hidden="true"`);
      assert.equal(inner.includes('focusable="false"'), true, `${rel} ${s.label} svg must have focusable="false"`);
      const textOnly = inner.replace(/<svg[\s\S]*?<\/svg>/g, '').trim();
      assert.equal(textOnly, '', `${rel} ${s.label} link must have no visible text outside the svg`);
    });
  }
});

test('22. Privacy and terms pages do not contain any social URLs', () => {
  const urls = [
    'https://x.com/KinNestApp',
    'https://www.instagram.com/kinnestapp/',
    'https://www.facebook.com/profile.php?id=61596038882101',
    'https://www.tiktok.com/@kinnestapp',
    'https://www.linkedin.com/showcase/kinnest-app/',
  ];
  for (const rel of ['privacy/index.html', 'terms/index.html']) {
    const html = fs.readFileSync(path.join(rootDir, rel), 'utf8');
    for (const url of urls) {
      assert.equal(html.includes(url), false, `${rel} must not contain ${url}`);
    }
  }
});

test('23. All 5 social links use https://', () => {
  const urls = [
    'https://x.com/KinNestApp',
    'https://www.instagram.com/kinnestapp/',
    'https://www.facebook.com/profile.php?id=61596038882101',
    'https://www.tiktok.com/@kinnestapp',
    'https://www.linkedin.com/showcase/kinnest-app/',
  ];
  for (const url of urls) {
    assert.equal(url.startsWith('https://'), true, `URL must start with https://: ${url}`);
  }
  for (const rel of ['index.html', 'get/index.html']) {
    const html = fs.readFileSync(path.join(rootDir, rel), 'utf8');
    const rowMatch = html.match(/<div class="foot-social">([\s\S]*?)<\/div>/);
    assert.ok(rowMatch, `${rel} must have .foot-social`);
    const socialHrefs = [...rowMatch[1].matchAll(/href="(http[^"]*)"/gi)].map((m) => m[1]);
    assert.equal(socialHrefs.length, 5, `${rel} .foot-social must have exactly 5 external http(s) links`);
    const footerMatch = html.match(/<footer[\s\S]*?<\/footer>/);
    assert.ok(footerMatch, `${rel} must have a footer`);
    const hrefs = [...footerMatch[0].matchAll(/href="(http[^"]*)"/gi)].map((m) => m[1]);
    for (const href of hrefs) {
      assert.equal(href.startsWith('https://'), true, `${rel} footer link must use https://: ${href}`);
    }
  }
});

test('24. index.html has exactly one Play badge image and its footer has no store badge or Coming soon sign', () => {
  const indexHtml = fs.readFileSync(path.join(rootDir, 'index.html'), 'utf8');
  const badgeCount = (indexHtml.match(/google-play-badge\.png/g) || []).length;
  assert.equal(badgeCount, 1, `index.html must contain exactly 1 Google Play badge image, found ${badgeCount}`);

  const indexFooterMatch = indexHtml.match(/<footer[\s\S]*?<\/footer>/);
  assert.ok(indexFooterMatch, 'index.html must have a footer');
  assert.equal(indexFooterMatch[0].includes('google-play-badge.png'), false, 'index.html footer must not contain store badge');
  assert.equal(/coming soon/i.test(indexFooterMatch[0]), false, 'index.html footer must not contain Coming soon sign');

  const getHtml = fs.readFileSync(path.join(rootDir, 'get', 'index.html'), 'utf8');
  const getFooterMatch = getHtml.match(/<footer[\s\S]*?<\/footer>/);
  assert.ok(getFooterMatch, 'get/index.html must have a footer');
  assert.equal(getFooterMatch[0].includes('google-play-badge.png'), false, 'get/index.html footer must not contain store badge');
  assert.equal(/coming soon/i.test(getFooterMatch[0]), false, 'get/index.html footer must not contain Coming soon sign');
});

test('26. Footer order in index.html and get/index.html is: follow-us icons, links, copyright (no disclaimer)', () => {
  for (const rel of ['index.html', 'get/index.html']) {
    const html = fs.readFileSync(path.join(rootDir, rel), 'utf8');
    const footerMatch = html.match(/<footer[\s\S]*?<\/footer>/);
    assert.ok(footerMatch, `${rel} must have a footer`);
    const f = footerMatch[0];
    const iSocial = f.indexOf('Follow us');
    const iLinks = f.indexOf('href="/privacy/"');
    const iCopy = f.indexOf('&copy; 2026 iphenna. KinNest is a product of iphenna.');
    assert.ok(iSocial >= 0, `${rel} footer missing Follow us`);
    assert.ok(iLinks >= 0, `${rel} footer missing legal/support links`);
    assert.ok(iCopy >= 0, `${rel} footer missing copyright`);
    assert.ok(iSocial < iLinks, `${rel} footer: Follow us must precede links`);
    assert.ok(iLinks < iCopy, `${rel} footer: links must precede copyright`);
    assert.equal(/law firm/i.test(f), false, `${rel} footer must not contain "law firm"`);
    assert.equal(/legal advice/i.test(f), false, `${rel} footer must not contain "legal advice"`);
    assert.equal(f.includes('foot-disc'), false, `${rel} footer must not leave an empty .foot-disc element`);
  }
});

test('27. Banner has exact attorney sentence without Questions/happy to help; FAQ and export bullet remain intact', () => {
  const html = fs.readFileSync(path.join(rootDir, 'index.html'), 'utf8');
  const bannerMatch = html.match(/<section class="cta-band"[^>]*>([\s\S]*?)<\/section>/);
  assert.ok(bannerMatch, 'index.html must contain .cta-band');
  const banner = bannerMatch[1];

  assert.equal(
    banner.includes('<p>Set up your parenting plan and share it with your attorney if necessary.</p>'),
    true,
    'banner must contain exact new sentence',
  );
  assert.equal(/Questions\?/i.test(banner), false, 'banner must not contain "Questions?"');
  assert.equal(/happy to help/i.test(banner), false, 'banner must not contain "happy to help"');

  assert.equal(
    html.includes('Is KinNest a court-approved record or legal advice?'),
    true,
    'FAQ legal question must remain intact',
  );
  assert.equal(
    html.includes('Ready to share with your attorney or mediator.'),
    true,
    'new export bullet must be present',
  );
  assert.equal(
    html.includes('Clear note: it is a record, not a court order'),
    false,
    'old export bullet must be gone',
  );
});

test('28. sample-record.webp matches new SHA-256 and index.html img width/height match real pixel size', () => {
  const imgPath = path.join(rootDir, 'assets', 'shots', 'sample-record.webp');
  const buf = fs.readFileSync(imgPath);
  const sha = crypto.createHash('sha256').update(buf).digest('hex');
  assert.equal(
    sha,
    '9a6fdac58d0f1226ac1b225dc8c1ced63d7785c42bd5fe0912dbda6f123c3351',
    'sample-record.webp SHA-256 mismatch',
  );

  const chunk = buf.toString('ascii', 12, 16);
  let w;
  let h;
  if (chunk === 'VP8X') {
    w = 1 + buf.readUIntLE(24, 3);
    h = 1 + buf.readUIntLE(27, 3);
  } else if (chunk === 'VP8 ') {
    w = buf.readUInt16LE(26) & 0x3fff;
    h = buf.readUInt16LE(28) & 0x3fff;
  } else if (chunk === 'VP8L') {
    const bits = buf.readUInt32LE(21);
    w = (bits & 0x3fff) + 1;
    h = ((bits >> 14) & 0x3fff) + 1;
  } else {
    throw new Error(`Unsupported WebP chunk: ${chunk}`);
  }
  assert.equal(w, 1000, `expected width 1000, got ${w}`);
  assert.equal(h, 1027, `expected height 1027, got ${h}`);

  const html = fs.readFileSync(path.join(rootDir, 'index.html'), 'utf8');
  const imgMatch = html.match(/<img\b[^>]*src="\/assets\/shots\/sample-record\.webp"[^>]*>/);
  assert.ok(imgMatch, 'index.html must reference /assets/shots/sample-record.webp');
  const tag = imgMatch[0];
  assert.equal(tag.includes(`width="${w}"`), true, `img tag must have width="${w}"`);
  assert.equal(tag.includes(`height="${h}"`), true, `img tag must have height="${h}"`);
  assert.equal(tag.includes('loading="lazy"'), true, 'img tag must keep loading="lazy"');
  assert.equal(
    tag.includes('alt="First page of a KinNest family record: family, parents, children, authentication code, QR code and the sections included"'),
    true,
    'img tag must have updated alt text',
  );
  assert.equal(
    html.includes('Preview of a sample record with made-up names.'),
    true,
    'caption must remain intact',
  );
});

test('29. FAQ legal answer uses exact new wording, old sentence is gone outside privacy/terms, question appears once', () => {
  const question = 'Is KinNest a court-approved record or legal advice?';
  const newAnswer = "KinNest keeps a clear, dated record of what you both agreed, with the full history. Prepare your parenting plan together (one of you proposes, the other accepts or declines), then export it to share with your attorney or mediator. It isn't a court order or legal advice, so for any court matter, have your attorney or mediator review it.";
  const oldSentence = 'If you need an agreement approved by a court, ask a lawyer or mediator.';

  const html = fs.readFileSync(path.join(rootDir, 'index.html'), 'utf8');
  const qCount = html.split(question).length - 1;
  assert.equal(qCount, 1, `FAQ question must appear exactly once, found ${qCount}`);
  assert.equal(
    html.includes(`<details><summary>${question}</summary><p>${newAnswer}</p></details>`),
    true,
    'FAQ legal answer must match exact new wording',
  );

  const hits = [];
  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (['.git', 'node_modules', '_probe', '_incoming_shots', 'tests', 'privacy', 'terms'].includes(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (/\.(html|css|js|json|md)$/i.test(entry.name)) {
        const txt = fs.readFileSync(full, 'utf8');
        if (txt.includes(oldSentence)) {
          hits.push(path.relative(rootDir, full));
        }
      }
    }
  }
  walk(rootDir);
  assert.deepEqual(hits, [], `Old FAQ sentence must be gone outside privacy/terms: ${hits.join(', ')}`);
});

test('30. index.html top nav order is About, Features, How it works, Pricing, FAQ, News, Support, Get the app', () => {
  const html = fs.readFileSync(path.join(rootDir, 'index.html'), 'utf8');
  const navMatch = html.match(/<nav aria-label="Main">([\s\S]*?)<\/nav>/);
  assert.ok(navMatch, 'index.html must have main nav');
  const labels = [...navMatch[1].matchAll(/<a\b[^>]*>([^<]+)<\/a>/g)].map((m) => m[1].trim());
  assert.deepEqual(
    labels,
    ['About', 'Features', 'How it works', 'Pricing', 'FAQ', 'News', 'Support', 'Get the app'],
    `Unexpected nav order: ${labels.join(', ')}`,
  );
  assert.equal(navMatch[1].includes('href="/about/"'), true, 'nav must link to /about/');
  assert.equal(navMatch[1].includes('href="/news/"'), true, 'nav must link to /news/');
});

test('31. about/index.html contains exact copy, metadata, lead before mission, no Our logo section, no argument, and 6 inline SVG icons', () => {
  const p = path.join(rootDir, 'about', 'index.html');
  assert.equal(fs.existsSync(p), true, 'about/index.html must exist');
  const html = fs.readFileSync(p, 'utf8');

  const leadText = "Our logo is the idea in one picture: two parents, side by side, with a child safe between them, held in the same nest. The child isn't a side of the story. The child is the center of it.";
  const missionText = "KinNest exists so that no child is forgotten in the middle of a separation. We give parents one calm place to work together on what matters most: their child's wellbeing.";

  const expectedSnippets = [
    '<title>About KinNest</title>',
    '<meta name="description" content="KinNest exists so that no child is forgotten in the middle of a separation.">',
    '<link rel="canonical" href="https://kinnest.iphenna.com/about/">',
    '<h1>Every child deserves two parents on the same page.</h1>',
    leadText,
    'Our mission',
    missionText,
    'Why we built it',
    "When a family moves into two homes, the child feels every missed message, every last-minute change and every tense handoff. Parents rarely mean for that to happen. They're tired, they're hurting, and they're working from different information. KinNest gives both parents the same page, so their energy goes into the child's life and not into the disagreement.",
    'Our values',
    'The child comes first.',
    "Every tool exists to protect the child's routine and peace.",
    'Two parents, one page.',
    'Both parents always see the same schedule, plans and record.',
    'Calm, not conflict.',
    'Built to lower the temperature, not to win arguments.',
    'Agreed, not assumed.',
    'Nothing changes until both parents say yes.',
    'Private, always.',
    'Only the two parents in a family see its information.',
    'Within reach.',
    'One plan covers both parents and all the children, for $9.99 a month or $99.99 a year.',
    'For parents with more than one family',
    'Some parents care for children in more than one family. Keep up to two families in one account and switch between them in a tap, each kept completely separate, so every child gets your full attention.',
  ];
  for (const snippet of expectedSnippets) {
    assert.equal(html.includes(snippet), true, `about/index.html missing: ${snippet}`);
  }

  assert.equal(/\bargument\b/i.test(html), false, 'about/index.html must not contain the word "argument"');
  assert.equal(/Our logo<\/h2>/i.test(html), false, 'about/index.html must not contain an "Our logo" heading');
  const mainMatch = html.match(/<main>([\s\S]*?)<\/main>/);
  assert.ok(mainMatch, 'about/index.html must contain <main>');
  assert.equal(mainMatch[1].includes('icon-512.png'), false, 'about/index.html body must not contain the logo image');
  assert.equal(mainMatch[1].includes('icon.png'), false, 'about/index.html body must not contain the logo image');

  const leadIdx = html.indexOf(leadText);
  const missionIdx = html.indexOf('<h2>Our mission</h2>');
  assert.ok(leadIdx >= 0 && missionIdx >= 0 && leadIdx < missionIdx, 'lead paragraph must appear before "Our mission" heading');

  const valuesMatch = html.match(/<div class="values-grid">([\s\S]*?)<\/div>\s*<\/div>\s*<\/section>/);
  assert.ok(valuesMatch, 'about/index.html must contain .values-grid');
  const svgs = [...valuesMatch[1].matchAll(/<svg\b[^>]*>/g)].map((m) => m[0]);
  assert.equal(svgs.length, 6, `about/index.html .values-grid must contain 6 inline SVGs, found ${svgs.length}`);
  for (const svg of svgs) {
    assert.equal(svg.includes('aria-hidden="true"'), true, `value SVG must have aria-hidden="true": ${svg}`);
    assert.equal(svg.includes('fill="currentColor"'), true, `value SVG must have fill="currentColor": ${svg}`);
  }
});

test('32. news/index.html contains exact metadata, H1, three cards, Play link, and Coming soon label', () => {
  const p = path.join(rootDir, 'news', 'index.html');
  assert.equal(fs.existsSync(p), true, 'news/index.html must exist');
  const html = fs.readFileSync(p, 'utf8');

  const expectedSnippets = [
    '<title>KinNest news</title>',
    '<meta name="description" content="News and updates from KinNest.">',
    '<link rel="canonical" href="https://kinnest.iphenna.com/news/">',
    '<h1>News</h1>',
    'Dec 29, 2026',
    'KinNest is now on Google Play',
    'One calm, private place for your shared calendar, handoffs, expenses, messages and notes.',
    'href="https://play.google.com/store/apps/details?id=com.iphenna.kinnest" rel="noopener"',
    'Get it on Google Play',
    'Two families, one account',
    'Switch between families in a tap, with each family kept completely separate.',
    'Coming soon',
    'iPhone version',
    'The iPhone version is on its way.',
    'href="mailto:kinnest@iphenna.com?subject=KinNest%20launch%20news"',
    'Tell me when it launches',
  ];
  for (const snippet of expectedSnippets) {
    assert.equal(html.includes(snippet), true, `news/index.html missing: ${snippet}`);
  }
  const dateMatches = html.match(/Dec 29, 2026/g) || [];
  assert.equal(dateMatches.length, 2, `news/index.html must have 2 dated posts (Coming soon card has no date), found ${dateMatches.length}`);
});

test('33. No HTML file contains forbidden comparative claims', () => {
  const forbidden = [/only app/i, /first app/i, /no other app/i, /no app offers/i];
  const hits = [];
  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (['.git', 'node_modules', '_probe', '_incoming_shots', 'tests'].includes(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (/\.html$/i.test(entry.name)) {
        const txt = fs.readFileSync(full, 'utf8');
        for (const re of forbidden) {
          if (re.test(txt)) {
            hits.push(`${path.relative(rootDir, full)}: ${re}`);
          }
        }
      }
    }
  }
  walk(rootDir);
  assert.deepEqual(hits, [], `Forbidden comparative claims found:\n${hits.join('\n')}`);
});

test('34. .cta-band CSS is full-bleed with border-radius:0, no max-width, no fixed width >100%', () => {
  const css = fs.readFileSync(path.join(rootDir, 'assets', 'home.css'), 'utf8');
  const bandMatches = [...css.matchAll(/\.cta-band\s*\{([^}]*)\}/g)].map((m) => m[1]).join(';');
  assert.ok(bandMatches.length > 0, 'assets/home.css must define .cta-band');
  assert.match(bandMatches, /border-radius\s*:\s*0\b/, '.cta-band must have border-radius:0');
  assert.equal(/max-width\s*:/i.test(bandMatches), false, '.cta-band must not set max-width');
  assert.equal(/width\s*:\s*\d{4,}px/i.test(bandMatches), false, '.cta-band must not set wide fixed pixel width');
  assert.match(bandMatches, /margin\s*:\s*0\b/, '.cta-band must have margin:0');
  assert.equal(/margin-left|margin-right/i.test(bandMatches), false, '.cta-band must not have side margins');

  for (const rel of ['index.html', 'about/index.html', 'news/index.html']) {
    const html = fs.readFileSync(path.join(rootDir, rel), 'utf8');
    assert.match(
      html,
      /<section class="cta-band"[^>]*>\s*<div class="w">/,
      `${rel} .cta-band must wrap content in centered <div class="w">`,
    );
  }
});

test('35. index, get, about, and news footers contain About, News, Privacy, Terms, Support, Delete account in exact order', () => {
  const expected = [
    { label: 'About', href: '/about/' },
    { label: 'News', href: '/news/' },
    { label: 'Privacy', href: '/privacy/' },
    { label: 'Terms', href: '/terms/' },
    { label: 'Support', href: '/support/' },
    { label: 'Delete account', href: '/delete-account/' },
  ];

  for (const rel of ['index.html', 'get/index.html', 'about/index.html', 'news/index.html']) {
    const html = fs.readFileSync(path.join(rootDir, rel), 'utf8');
    const linksMatch = html.match(/<div class="foot-links">([\s\S]*?)<\/div>/);
    assert.ok(linksMatch, `${rel} footer must contain .foot-links`);
    const actual = [...linksMatch[1].matchAll(/<a\b[^>]*href="([^"]*)"[^>]*>([^<]+)<\/a>/g)].map((m) => ({
      href: m[1],
      label: m[2].trim(),
    }));
    assert.deepEqual(actual, expected, `${rel} footer links mismatch`);
  }
});

test('25. No HTML file references apple-app-store-badge.svg', () => {
  const hits = [];
  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (['.git', 'node_modules', '_probe', '_incoming_shots', 'tests'].includes(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (/\.html$/i.test(entry.name)) {
        const txt = fs.readFileSync(full, 'utf8');
        if (txt.includes('apple-app-store-badge.svg')) {
          hits.push(path.relative(rootDir, full));
        }
      }
    }
  }
  walk(rootDir);
  assert.deepEqual(hits, [], `No HTML file may reference apple-app-store-badge.svg: ${hits.join(', ')}`);
});
