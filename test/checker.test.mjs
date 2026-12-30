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
  DEFAULT_SEARCH_CRAWLERS,
  evaluateRobotsAccess,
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
    assert.equal(report.robots.allowsSearchCrawlers, true);
    assert.deepEqual(report.robots.blockedCrawlers, []);
    assert.deepEqual(report.jsonLd.types, ['Organization', 'WebSite']);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('flags Disallow: / even when a valid https sitemap is declared', () => {
  const robots = [
    'User-agent: *',
    'Disallow: /',
    'Sitemap: https://example.com/sitemap-index.xml',
  ].join('\n');
  const result = checkRobotsTxt(robots);
  assert.equal(result.ok, false);
  assert.equal(result.hasSitemap, true);
  assert.equal(result.allowsSearchCrawlers, false);
  assert.deepEqual(result.blockedCrawlers, [...DEFAULT_SEARCH_CRAWLERS]);
  assert.deepEqual(result.allowedCrawlers, []);
  assert.ok(result.issues.some((issue) => issue.includes('blocks search crawlers')));
});

test('specific crawler groups override wildcard and multiple User-agent lines share rules', () => {
  const robots = [
    'User-agent: *',
    'Disallow: /',
    '',
    'User-agent: OAI-SearchBot',
    'User-agent: PerplexityBot',
    'Allow: /',
    '',
    'Sitemap: https://example.com/sitemap.xml',
  ].join('\n');

  const result = checkRobotsTxt(robots);
  assert.equal(result.ok, false);
  assert.equal(result.allowsSearchCrawlers, false);
  assert.deepEqual(result.allowedCrawlers, ['OAI-SearchBot', 'PerplexityBot']);
  assert.deepEqual(result.blockedCrawlers, ['Googlebot']);
  assert.equal(result.crawlers.Googlebot, 'blocked');
  assert.equal(result.crawlers['OAI-SearchBot'], 'allowed');
  assert.equal(result.crawlers.PerplexityBot, 'allowed');

  // Empty Disallow in a specific group overrides wildcard Disallow: /
  const emptyDisallow = [
    'User-agent: *',
    'Disallow: /',
    'User-agent: Googlebot',
    'Disallow:',
    'User-agent: OAI-SearchBot',
    'User-agent: PerplexityBot',
    'Allow: /',
    'Sitemap: https://example.com/sitemap.xml',
  ].join('\n');
  const allowedAll = checkRobotsTxt(emptyDisallow);
  assert.equal(allowedAll.ok, true);
  assert.equal(allowedAll.allowsSearchCrawlers, true);
});

test('evaluates RFC 9309 longest-match specificity, equal-length Allow tie-break, and group merging', () => {
  const robots = [
    'User-agent: Googlebot',
    'Allow: /public/docs/',
    'Disallow: /public/',
    '',
    'User-agent: googlebot',
    'Disallow: /tie-path',
    'Allow: /tie-path',
  ].join('\n');

  assert.equal(evaluateRobotsAccess(robots, 'Googlebot', '/public/docs/guide').allowed, true);
  assert.equal(evaluateRobotsAccess(robots, 'Googlebot', '/public/secret').allowed, false);
  // Tie-break favors Allow when pattern octet lengths are equal
  assert.equal(evaluateRobotsAccess(robots, 'Googlebot', '/tie-path').allowed, true);
  assert.equal(evaluateRobotsAccess(robots, 'Googlebot', '/tie-path/child').allowed, true);
});

test('supports wildcard *, end anchor $, comments, and blank lines', () => {
  const robots = [
    '# Header comment',
    'User-agent: * # default crawler group',
    '',
    'Disallow: /*.pdf$',
    'Allow: /brochure.pdf$',
    'Disallow: /tmp/*/private',
    'Allow: /$',
    'Sitemap: https://example.com/sitemap.xml # inline comment',
  ].join('\n');

  assert.equal(checkRobotsTxt(robots).ok, true);
  assert.equal(evaluateRobotsAccess(robots, 'Googlebot', '/').allowed, true);
  assert.equal(evaluateRobotsAccess(robots, 'Googlebot', '/report.pdf').allowed, false);
  assert.equal(evaluateRobotsAccess(robots, 'Googlebot', '/report.pdf?download=1').allowed, true);
  assert.equal(evaluateRobotsAccess(robots, 'Googlebot', '/brochure.pdf').allowed, true);
  assert.equal(evaluateRobotsAccess(robots, 'Googlebot', '/tmp/abc/private/file').allowed, false);
  assert.equal(evaluateRobotsAccess(robots, 'Googlebot', '/tmp/abc/public').allowed, true);
});

test('returns unknown for missing, empty, malformed, ungrouped, or ambiguous robots.txt', () => {
  const missing = checkRobotsTxt('');
  assert.equal(missing.ok, false);
  assert.equal(missing.allowsSearchCrawlers, 'unknown');
  assert.deepEqual(missing.unknownCrawlers, [...DEFAULT_SEARCH_CRAWLERS]);

  const whitespace = checkRobotsTxt('   \n  \n');
  assert.equal(whitespace.allowsSearchCrawlers, 'unknown');

  const malformed = checkRobotsTxt('User-agent: *\nnot-a-valid-line\nAllow: /\n');
  assert.equal(malformed.ok, false);
  assert.equal(malformed.allowsSearchCrawlers, 'unknown');

  const orphanRule = checkRobotsTxt('Disallow: /\nUser-agent: *\nAllow: /\n');
  assert.equal(orphanRule.ok, false);
  assert.equal(orphanRule.allowsSearchCrawlers, 'unknown');

  const midAnchor = checkRobotsTxt(
    'User-agent: *\nDisallow: /foo$bar\nSitemap: https://example.com/sitemap.xml\n',
  );
  assert.equal(midAnchor.ok, false);
  assert.equal(midAnchor.allowsSearchCrawlers, 'unknown');

  const emptyTrailingGroup = checkRobotsTxt(
    'User-agent: *\nSitemap: https://example.com/sitemap.xml\n',
  );
  assert.equal(emptyTrailingGroup.ok, false);
  assert.equal(emptyTrailingGroup.allowsSearchCrawlers, 'unknown');

  const noWildcardOrMatch = checkRobotsTxt(
    'User-agent: SomeOtherBot\nDisallow: /\nSitemap: https://example.com/sitemap.xml\n',
  );
  assert.equal(noWildcardOrMatch.ok, false);
  assert.equal(noWildcardOrMatch.allowsSearchCrawlers, 'unknown');
});

test('flags missing or expired discovery signals clearly', () => {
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
