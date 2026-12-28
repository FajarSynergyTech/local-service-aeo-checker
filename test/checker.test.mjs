import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  auditStaticDir,
  checkHtmlJsonLd,
  checkLlmsTxt,
  checkRobotsTxt,
  checkSecurityTxt,
} from '../src/index.mjs';

test('validates compliant robots.txt, llms.txt, security.txt, and JSON-LD directory', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'aeo-check-'));
  try {
    mkdirSync(path.join(dir, '.well-known'));
    writeFileSync(
      path.join(dir, 'robots.txt'),
      'User-agent: *\nAllow: /\nSitemap: https://example.com/sitemap-index.xml\n',
    );
    writeFileSync(
      path.join(dir, 'llms.txt'),
      '# Example Local Service\n\n> Simple summary.\n\n- [Pricing](https://example.com/pricing)\n',
    );
    writeFileSync(
      path.join(dir, '.well-known/security.txt'),
      'Contact: mailto:security@example.com\nExpires: 2027-12-31T00:00:00Z\n',
    );
    writeFileSync(
      path.join(dir, 'index.html'),
      '<html><head><script type="application/ld+json">{"@context":"https://schema.org","@graph":[{"@type":"Organization","name":"Example"},{"@type":"WebSite","url":"https://example.com"}]}</script></head></html>',
    );
    const report = auditStaticDir(dir, new Date('2026-12-28T00:00:00Z'));
    assert.equal(report.ok, true);
    assert.deepEqual(report.jsonLd.types, ['Organization', 'WebSite']);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('flags missing or expired discovery signals clearly', () => {
  assert.equal(checkRobotsTxt('').ok, false);
  assert.equal(checkLlmsTxt('no heading here').ok, false);
  assert.equal(
    checkSecurityTxt(
      'Contact: mailto:sec@example.com\nExpires: 2020-01-01T00:00:00Z\n',
      new Date('2026-12-28T00:00:00Z'),
    ).ok,
    false,
  );
  assert.equal(checkHtmlJsonLd('<script type="application/ld+json">{bad</script>').ok, false);
});
