import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';

const REQUIRED_JSON_LD_TYPES = new Set([
  'Organization',
  'LocalBusiness',
  'SoftwareApplication',
  'WebSite',
  'BreadcrumbList',
]);

export function checkRobotsTxt(content) {
  const issues = [];
  if (!content || !content.trim()) {
    return { ok: false, issues: ['robots.txt is missing or empty'] };
  }
  if (!/^Sitemap:\s*https:\/\/\S+/im.test(content)) {
    issues.push('robots.txt should declare an https:// Sitemap directive');
  }
  if (!/User-agent:\s*\*/i.test(content)) {
    issues.push('robots.txt should include a default User-agent: * block');
  }
  return {
    ok: issues.length === 0,
    hasSitemap: /^Sitemap:\s*https:\/\/\S+/im.test(content),
    allowsSearchCrawlers: /User-agent:\s*(?:OAI-SearchBot|PerplexityBot|Googlebot|\*)/i.test(content),
    issues,
  };
}

export function checkLlmsTxt(content) {
  const issues = [];
  if (!content || !content.trim()) {
    return { ok: false, issues: ['llms.txt is missing or empty'] };
  }
  const lines = content.trim().split(/\r?\n/);
  if (!lines[0].startsWith('# ')) {
    issues.push('llms.txt should start with a level-1 Markdown heading (# Title)');
  }
  if (!content.includes('https://')) {
    issues.push('llms.txt should include canonical https:// links');
  }
  return { ok: issues.length === 0, issues };
}

export function checkSecurityTxt(content, now = new Date()) {
  const issues = [];
  if (!content || !content.trim()) {
    return { ok: false, issues: ['.well-known/security.txt is missing or empty'] };
  }
  if (!/^Contact:\s*(?:mailto:|https:\/\/)\S+/im.test(content)) {
    issues.push('security.txt requires at least one Contact: URI');
  }
  const expiresMatch = /^Expires:\s*(\S+)/im.exec(content);
  if (!expiresMatch) {
    issues.push('security.txt requires an Expires: RFC 3339 timestamp');
  } else {
    const expiresMs = Date.parse(expiresMatch[1]);
    if (!Number.isFinite(expiresMs)) {
      issues.push('security.txt Expires: timestamp is invalid');
    } else if (expiresMs <= now.getTime()) {
      issues.push('security.txt Expires: timestamp is in the past');
    }
  }
  return { ok: issues.length === 0, issues };
}

export function extractJsonLdTypes(html) {
  const found = [];
  const scriptRe = /<script\b[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi;
  let match;
  while ((match = scriptRe.exec(html ?? '')) !== null) {
    try {
      const parsed = JSON.parse(match[1].trim());
      const nodes = Array.isArray(parsed)
        ? parsed
        : Array.isArray(parsed?.['@graph'])
          ? parsed['@graph']
          : [parsed];
      for (const node of nodes) {
        if (typeof node?.['@type'] === 'string') found.push(node['@type']);
        if (Array.isArray(node?.['@type'])) {
          for (const t of node['@type']) {
            if (typeof t === 'string') found.push(t);
          }
        }
      }
    } catch {
      found.push('__INVALID_JSON__');
    }
  }
  return found;
}

export function checkHtmlJsonLd(html) {
  const types = extractJsonLdTypes(html);
  const issues = [];
  if (types.includes('__INVALID_JSON__')) {
    issues.push('index.html contains malformed application/ld+json');
  }
  const validTypes = types.filter((t) => REQUIRED_JSON_LD_TYPES.has(t));
  if (validTypes.length === 0) {
    issues.push(
      'index.html should include structured data (Organization, LocalBusiness, SoftwareApplication, WebSite, or BreadcrumbList)',
    );
  }
  return { ok: issues.length === 0, types: [...new Set(types)], issues };
}

export function auditStaticDir(dir, now = new Date()) {
  const readOptional = (rel) => {
    const target = path.join(dir, rel);
    return existsSync(target) ? readFileSync(target, 'utf8') : '';
  };
  const robots = checkRobotsTxt(readOptional('robots.txt'));
  const llms = checkLlmsTxt(readOptional('llms.txt'));
  const security = checkSecurityTxt(readOptional('.well-known/security.txt'), now);
  const jsonLd = checkHtmlJsonLd(readOptional('index.html'));
  const ok = robots.ok && llms.ok && security.ok && jsonLd.ok;
  return { ok, robots, llms, security, jsonLd };
}
