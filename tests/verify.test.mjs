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
    "When a family separates and moves into two homes, the child feels every missed message, every last-minute change and every tense handoff. Parents rarely mean for that to happen. They're tired, they're hurting, and they're working from different information. KinNest gives both parents the same page, so their energy goes into the child's life and not into the disagreement.",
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

test('36. news/two-homes-one-page/index.html contains exact metadata, H2 order, copy, payment/survey sentences, and closing link', () => {
  const p = path.join(rootDir, 'news', 'two-homes-one-page', 'index.html');
  assert.equal(fs.existsSync(p), true, 'news/two-homes-one-page/index.html must exist');
  const html = fs.readFileSync(p, 'utf8');
  const norm = (s) => s.replace(/<[^>]+>/g, ' ').replace(/&rsquo;|&lsquo;|&#39;/g, "'").replace(/&amp;/g, '&').replace(/\s+/g, ' ').trim();
  const bodyNorm = norm(html);

  assert.equal(html.includes('<title>Two homes, one page: KinNest is here for co-parents</title>'), true);
  assert.equal(html.includes('<meta name="description" content="KinNest is a calm, private place for co-parents to share a calendar, handoffs, requests, expenses and messages. Now on Google Play.">'), true);
  assert.equal(html.includes('<link rel="canonical" href="https://kinnest.iphenna.com/news/two-homes-one-page/">'), true);
  assert.equal(html.includes('property="og:image"'), false, 'article page must not include og:image');
  assert.equal(html.includes('href="/news/"'), true);
  assert.equal(html.includes('← News'), true);
  assert.equal(html.includes('<h1>Two homes, one page: KinNest is here for co-parents</h1>'), true);
  assert.equal(html.includes('Dec 30, 2026'), true);

  const expectedH2s = [
    'The idea behind it',
    'A schedule that fits your family',
    'Handoffs, made calm',
    'When plans change, both parents say yes',
    'Expenses: track it here, pay it your way',
    'Messages and notes that stay on topic',
    'A parenting plan, built together',
    'A clear, dated record you can share',
    'Made for real families',
    'Simple, honest pricing',
    'Get started in minutes',
    'An invitation',
  ];
  const articleMatch = html.match(/<article\b[^>]*>([\s\S]*?)<\/article>/);
  assert.ok(articleMatch, 'article page must contain <article>');
  const actualH2s = [...articleMatch[1].matchAll(/<h2[^>]*>([^<]+)<\/h2>/g)].map((m) => m[1].trim());
  assert.deepEqual(actualH2s, expectedH2s, 'H2 order mismatch');

  const requiredSnippets = [
    'A calm, private place for your shared calendar, handoffs, requests, expenses and messages, built around the person who matters most: your child.',
    "When a family separates, a child's world gets bigger and harder to hold together. There are two bedrooms, two routines and two sets of rules. A child shouldn't have to carry the weight of keeping all of it straight. That job belongs to the adults.",
    "We built KinNest for the adults who want to do that job well. If you're co-parenting, we invite you to download it today, set up your family in a few minutes, and invite your co-parent to join you.",
    "Most of the tension in co-parenting isn't about the big things. It's about the small ones. Who has the kids this weekend? Did you see my message? What time is the handoff? Who paid for the dentist? When two people work from different information, even a simple question can turn into a hard conversation.",
    "KinNest gives both parents the same page. Everything lives in one place you both can see, so your energy goes into your child's life and not into sorting out what was said.",
    "Every family's rhythm is different, so KinNest starts with the patterns families already use: alternating weeks, 2-2-3, 2-2-5-5, 3-4-4-3, 5-2-2-5, or a primary home with scheduled visits. If yours is different, build your own. Choose a 7, 14 or 28-day cycle and set each day to either parent. Start it on any day of the week, and choose how long it runs, from three months to five years. Once it's in, both parents see the same calendar with the same days. Nobody has to remember whose turn it is.",
    "Handoffs are often the most delicate moment of the week. KinNest keeps the details in one place: the usual time, who picks up or drops off (or whether you meet in the middle), the location and a short note. Each parent gets a handoff reminder on their own phone, one, two or four hours ahead, with an optional reminder the evening before. Reminders are worded generically, so no names, places or children's details show on a lock screen.",
    'The handoff terms change only by agreement. One parent proposes, the other accepts or declines, and the history is kept.',
    "Life doesn't follow a calendar. A work trip comes up, a school event moves, a birthday lands on the wrong weekend. In KinNest, either parent can send a request: a schedule swap, a short outing, a visit of up to seven days, or a holiday or school break of up to fourteen days. The other parent accepts or declines, and nothing changes until both agree.",
    'That one rule changes the tone of the whole conversation. Instead of assuming or demanding, you ask. Instead of a disagreement in a text thread, you get a clear answer and a clear record.',
    'Shared costs are a common source of strain, and KinNest keeps them clear without getting in the way of how you pay. You send the money through the payment app or bank transfer you already use and trust. KinNest keeps the record.',
    "Log an expense as it happens: the amount, the category (medical, school, activities, clothing, childcare or other), a photo of the receipt (or a note on why there isn't one), and how it's split: 50/50 or a custom share. Your co-parent reviews it and can approve it or ask a question. Once it's approved, it counts toward a running balance of who owes whom. When the money has been paid back, mark the expenses as paid back. Recurring bills have their own place, and a spending summary shows where the money goes.",
    "Because KinNest doesn't process payments, there are no payment fees to pass on to you. That is one of the ways we keep one plan for both parents at $9.99 a month. There are no month-end surprises and no digging through old messages.",
    'Some parents may prefer to pay inside the app. We plan to carry out a survey of families to decide whether to offer in-app payments, so your voice shapes what we build next.',
    'KinNest has a private message thread just for the two of you, built for the practical details of raising your child. Handoff notes are a separate place for the things that travel with your child: a missing library book, a new medicine schedule, a note about a rough night. They keep co-parenting conversations apart from the rest of your life, so you can find a past agreement in seconds.',
    "Use the parenting plan to write down what you've agreed. One parent proposes an item, the other accepts or declines, and the app keeps the history. It's a clear, shared reference for both homes.",
    'Every agreement, change and expense is kept with its date, so there is a complete history of what you both decided. When you want it on paper, export it. The stamped PDF comes with a verification code, so the record can be checked. You can share it with your attorney or mediator if you need to. The CSV export stays free, even after a trial.',
    'Up to two families in one account.',
    'Some parents care for children in more than one family. Keep up to two families in one account and switch between them in a tap, each kept completely separate.',
    'Up to six children per family, listed by legal first name only, so the app holds no more than it needs.',
    'Private by design.',
    'Only the two parents in a family see its information.',
    "Built to protect the child's routine.",
    "Every feature exists to keep your child's week predictable and peaceful.",
    'KinNest is $9.99 a month or $99.99 a year, which saves 17%. One plan covers both parents and all the children in a family, with no per-parent fees. Every family starts with a 14-day free trial, with full access for both parents and no card needed to begin. If you decide not to subscribe, your records stay viewable and your CSV export stays free.',
    'Download KinNest from Google Play.',
    'Create your account and set up your family.',
    "Add your child's schedule and the handoff details.",
    "Invite your co-parent. When they join, you're both on the same page.",
    "KinNest is available now on Google Play for families in the United States. The iPhone version is on its way, and you can tell us you'd like to hear when it launches, using the link at the bottom of the page.",
    "Co-parenting asks a lot of people on some of their hardest days. We can't make it easy, but we can make it calmer. If you and your co-parent are ready to put your child at the center and keep the tension out of the middle, we'd be glad to have you.",
    'Download KinNest on Google Play',
    'and give your child two parents on the same page.',
  ];
  for (const s of requiredSnippets) {
    assert.equal(bodyNorm.includes(s), true, `article missing snippet: ${s.slice(0, 70)}`);
  }
  assert.match(
    html,
    /<a\b[^>]*href="https:\/\/play\.google\.com\/store\/apps\/details\?id=com\.iphenna\.kinnest"[^>]*rel="noopener"[^>]*>Download KinNest on Google Play<\/a>/,
    'closing link must point to Google Play with rel="noopener"',
  );
  assert.equal(bodyNorm.includes("Because KinNest doesn't process payments"), true);
  assert.equal(bodyNorm.includes('We plan to carry out a survey of families to decide whether to offer in-app payments'), true);
});

test('37. No HTML file contains forbidden claims, payment app names, AI image wording, or old About phrase', () => {
  const forbidden = [
    /only app/i,
    /first app/i,
    /no other app/i,
    /no app offers/i,
    /\bvenmo\b/i,
    /\bzelle\b/i,
    /\bpaypal\b/i,
    /cash app/i,
    /apple pay/i,
    /ai-generated/i,
    /ai generated/i,
    /generated by ai/i,
    /ai image/i,
    /when a family moves into two homes/i,
  ];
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
  assert.deepEqual(hits, [], `Forbidden strings found:\n${hits.join('\n')}`);
});

test('38. assets/news/ images match exact SHA-256 hashes; article has 4 exact imgs; news-siblings.webp unused', () => {
  const expected = {
    'news-phone.webp': '9519815e59ddbd65631e466fb615feae9a8ae1c509e7bd06a3e8693679284e51',
    'news-siblings.webp': '8623914ca855eb926b381c65802693934598cf1536e3cb2f0272807435341bba',
    'news-hug.webp': '8b360015c4445fa46813478600381ee157e80e6a2d18c23d0be01a8627adcc05',
    'news-backpack.webp': '4afe6168384c1521f64402139d9b03c0ff955b7d469c1e0d488aa6efdec5f31b',
    'news-homework.webp': 'c7426c4b7510209dcd98ecc0d1140d7afcc3f14c02836601d9c2bcdbb755db7b',
  };
  for (const [name, hash] of Object.entries(expected)) {
    const p = path.join(rootDir, 'assets', 'news', name);
    assert.equal(fs.existsSync(p), true, `Missing ${p}`);
    const actual = crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
    assert.equal(actual, hash, `${name} SHA-256 mismatch`);
  }

  const html = fs.readFileSync(path.join(rootDir, 'news', 'two-homes-one-page', 'index.html'), 'utf8');
  const articleMatch = html.match(/<article\b[^>]*>([\s\S]*?)<\/article>/);
  assert.ok(articleMatch, 'article must contain <article>');
  const imgs = [...articleMatch[1].matchAll(/<img\b[^>]*>/g)].map((m) => m[0]);
  assert.equal(imgs.length, 4, `article must have exactly 4 <img> tags, found ${imgs.length}`);

  const specs = [
    { src: '/assets/news/news-phone.webp', alt: 'A parent smiling as they look at a phone', lazy: false },
    { src: '/assets/news/news-backpack.webp', alt: 'A parent helping a child with a school backpack', lazy: true },
    { src: '/assets/news/news-homework.webp', alt: 'A parent and child doing homework together at a table', lazy: true },
    { src: '/assets/news/news-hug.webp', alt: 'A parent and child sharing a warm hug', lazy: true },
  ];
  specs.forEach((s, i) => {
    const tag = imgs[i];
    assert.equal(tag.includes(`src="${s.src}"`), true, `img ${i} must have src ${s.src}`);
    assert.equal(tag.includes(`alt="${s.alt}"`), true, `img ${i} must have exact alt`);
    assert.equal(tag.includes('width="800"'), true, `img ${i} must have width="800"`);
    assert.equal(tag.includes('height="1000"'), true, `img ${i} must have height="1000"`);
    assert.equal(tag.includes('decoding="async"'), true, `img ${i} must have decoding="async"`);
    assert.equal(tag.includes('loading="lazy"'), s.lazy, `img ${i} lazy=${s.lazy}`);
  });

  const sibHits = [];
  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (['.git', 'node_modules', '_probe', '_incoming_shots', 'tests'].includes(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (/\.(html|css|js)$/i.test(entry.name)) {
        if (fs.readFileSync(full, 'utf8').includes('news-siblings.webp')) {
          sibHits.push(path.relative(rootDir, full));
        }
      }
    }
  }
  walk(rootDir);
  assert.deepEqual(sibHits, [], `news-siblings.webp must not be referenced anywhere: ${sibHits.join(', ')}`);
});

test('39. news/index.html first card links to new article with lazy thumbnail; article footer matches order and 5 social icons', () => {
  const newsHtml = fs.readFileSync(path.join(rootDir, 'news', 'index.html'), 'utf8');
  const firstCardMatch = newsHtml.match(/<article\b[^>]*>([\s\S]*?)<\/article>/);
  assert.ok(firstCardMatch, 'news/index.html must contain at least one article card');
  const card = firstCardMatch[1];
  assert.equal(card.includes('Dec 30, 2026'), true);
  assert.equal(card.includes('Two homes, one page: KinNest is here for co-parents'), true);
  assert.equal(card.includes('A calm, private place for your shared calendar, handoffs, requests, expenses and messages, built around your child. Download it today and invite your co-parent.'), true);
  assert.equal(card.includes('href="/news/two-homes-one-page/"'), true);
  assert.equal(card.includes('Read more'), true);
  assert.equal(card.includes('src="/assets/news/news-phone.webp"'), true);
  assert.equal(card.includes('loading="lazy"'), true);
  assert.equal(card.includes('alt="A parent smiling as they look at a phone"'), true);

  const artHtml = fs.readFileSync(path.join(rootDir, 'news', 'two-homes-one-page', 'index.html'), 'utf8');
  const linksMatch = artHtml.match(/<div class="foot-links">([\s\S]*?)<\/div>/);
  assert.ok(linksMatch, 'article footer must contain .foot-links');
  const actual = [...linksMatch[1].matchAll(/<a\b[^>]*href="([^"]*)"[^>]*>([^<]+)<\/a>/g)].map((m) => ({
    href: m[1],
    label: m[2].trim(),
  }));
  assert.deepEqual(actual, [
    { label: 'About', href: '/about/' },
    { label: 'News', href: '/news/' },
    { label: 'Privacy', href: '/privacy/' },
    { label: 'Terms', href: '/terms/' },
    { label: 'Support', href: '/support/' },
    { label: 'Delete account', href: '/delete-account/' },
  ]);
  for (const aria of ['KinNest on X', 'KinNest on Instagram', 'KinNest on Facebook', 'KinNest on TikTok', 'KinNest on LinkedIn']) {
    assert.equal(artHtml.includes(`aria-label="${aria}"`), true, `article footer missing ${aria}`);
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
