import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';

export const DEFAULT_SEARCH_CRAWLERS = Object.freeze([
  'Googlebot',
  'OAI-SearchBot',
  'PerplexityBot',
]);

const REQUIRED_JSON_LD_TYPES = new Set([
  'Organization',
  'LocalBusiness',
  'SoftwareApplication',
  'WebSite',
  'BreadcrumbList',
]);

const USER_AGENT_TOKEN_RE = /^(?:\*|[a-z0-9._-]+)$/i;
const DIRECTIVE_NAME_RE = /^[a-z-]+$/i;

function stripComment(line) {
  const hashIdx = line.indexOf('#');
  return (hashIdx === -1 ? line : line.slice(0, hashIdx)).trim();
}

function normalizePercentHex(value) {
  return value.replace(/%[0-9a-f]{2}/gi, (match) => match.toUpperCase());
}

/**
 * Matches a single RFC 9309 Allow/Disallow pattern against a URL path without
 * backtracking regexes. Supports `*` wildcards and trailing `$` end anchors.
 */
function matchesRobotsPattern(pattern, targetPath) {
  if (!pattern) return false;
  const anchored = pattern.endsWith('$');
  const core = normalizePercentHex(anchored ? pattern.slice(0, -1) : pattern);
  const candidate = normalizePercentHex(targetPath);

  const segments = core.split('*');
  // RFC 9309 patterns start with '/'; first literal segment must match at index 0.
  let pos = 0;
  if (!candidate.startsWith(segments[0])) return false;
  pos = segments[0].length;

  for (let i = 1; i < segments.length; i += 1) {
    const seg = segments[i];
    if (seg === '') continue;
    if (anchored && i === segments.length - 1) {
      return candidate.length - seg.length >= pos && candidate.endsWith(seg);
    }
    const found = candidate.indexOf(seg, pos);
    if (found === -1) return false;
    pos = found + seg.length;
  }

  return anchored ? pos === candidate.length : true;
}

export function parseRobotsTxt(content) {
  const text = String(content ?? '').replace(/^\uFEFF/, '');
  const lines = text.split(/\r?\n/);
  const groups = [];
  const sitemaps = [];
  const malformedLines = [];
  const ambiguousLines = [];

  let currentGroup = null;

  for (let idx = 0; idx < lines.length; idx += 1) {
    const lineNo = idx + 1;
    const cleaned = stripComment(lines[idx]);
    if (!cleaned) continue;

    const colonIdx = cleaned.indexOf(':');
    if (colonIdx === -1) {
      malformedLines.push(`line ${lineNo}: missing ":" separator`);
      continue;
    }

    const field = cleaned.slice(0, colonIdx).trim().toLowerCase();
    const value = cleaned.slice(colonIdx + 1).trim();

    if (!DIRECTIVE_NAME_RE.test(field)) {
      malformedLines.push(`line ${lineNo}: invalid directive name "${field}"`);
      continue;
    }

    if (field === 'sitemap') {
      if (!value) {
        malformedLines.push(`line ${lineNo}: empty Sitemap directive`);
      } else {
        sitemaps.push(value);
      }
      continue;
    }

    if (field === 'user-agent') {
      if (!value || !USER_AGENT_TOKEN_RE.test(value)) {
        malformedLines.push(`line ${lineNo}: invalid User-agent token "${value}"`);
        currentGroup = null;
        continue;
      }
      const token = value.toLowerCase();
      if (!currentGroup || currentGroup.hasDirective) {
        currentGroup = { userAgents: [token], rules: [], hasDirective: false };
        groups.push(currentGroup);
      } else {
        currentGroup.userAgents.push(token);
      }
      continue;
    }

    if (field === 'allow' || field === 'disallow') {
      if (!currentGroup) {
        malformedLines.push(`line ${lineNo}: ${field} rule appears before any User-agent`);
        continue;
      }
      currentGroup.hasDirective = true;
      if (value === '') {
        continue;
      }
      if (!value.startsWith('/')) {
        malformedLines.push(`line ${lineNo}: ${field} pattern must start with "/"`);
        continue;
      }
      const dollarIdx = value.indexOf('$');
      if (dollarIdx !== -1 && dollarIdx !== value.length - 1) {
        ambiguousLines.push(`line ${lineNo}: "$" anchor is only valid at the end of ${field} pattern`);
        continue;
      }
      currentGroup.rules.push({ type: field, pattern: value });
      continue;
    }
    // Non-standard or advisory directives (e.g. Crawl-delay) are ignored safely.
  }

  for (const group of groups) {
    if (!group.hasDirective) {
      ambiguousLines.push(
        `User-agent group (${group.userAgents.join(', ')}) has no Allow/Disallow directives`,
      );
    }
  }

  return { groups, sitemaps, malformedLines, ambiguousLines };
}

function normalizePath(targetPath) {
  if (typeof targetPath !== 'string' || !targetPath) return '/';
  return targetPath.startsWith('/') ? targetPath : `/${targetPath}`;
}

export function evaluateRobotsAccess(parsedOrContent, userAgent, targetPath = '/') {
  const parsed =
    typeof parsedOrContent === 'string' ? parseRobotsTxt(parsedOrContent) : parsedOrContent;
  if (!parsed || !Array.isArray(parsed.groups) || parsed.groups.length === 0) {
    return { allowed: 'unknown', reason: 'no valid User-agent groups', matchedRule: null };
  }
  if (parsed.malformedLines.length > 0) {
    return { allowed: 'unknown', reason: 'robots.txt contains malformed directives', matchedRule: null };
  }
  if (parsed.ambiguousLines.length > 0) {
    return { allowed: 'unknown', reason: 'robots.txt contains ambiguous directives', matchedRule: null };
  }

  const ua = String(userAgent ?? '').trim().toLowerCase();
  const specificGroups = parsed.groups.filter((g) => g.userAgents.includes(ua));
  const selectedGroups =
    specificGroups.length > 0
      ? specificGroups
      : parsed.groups.filter((g) => g.userAgents.includes('*'));

  if (selectedGroups.length === 0) {
    return { allowed: 'unknown', reason: `no matching group for ${userAgent}`, matchedRule: null };
  }

  const rules = selectedGroups.flatMap((g) => g.rules);
  const pathToCheck = normalizePath(targetPath);

  let bestRule = null;
  let bestLength = -1;

  for (const rule of rules) {
    if (!matchesRobotsPattern(rule.pattern, pathToCheck)) continue;
    const matchLength = Buffer.byteLength(rule.pattern, 'utf8');
    // RFC 9309 Section 2.2.2: longest pattern in octets wins; Allow wins ties.
    if (
      matchLength > bestLength ||
      (matchLength === bestLength && rule.type === 'allow' && bestRule?.type === 'disallow')
    ) {
      bestRule = rule;
      bestLength = matchLength;
    }
  }

  if (!bestRule) {
    return { allowed: true, reason: 'no matching Disallow rule', matchedRule: null };
  }
  return {
    allowed: bestRule.type === 'allow',
    reason: `${bestRule.type === 'allow' ? 'Allow' : 'Disallow'}: ${bestRule.pattern}`,
    matchedRule: bestRule,
  };
}

export function checkRobotsTxt(content, options = {}) {
  const targetPath = normalizePath(options.path ?? '/');
  const crawlerList = options.crawlers ?? DEFAULT_SEARCH_CRAWLERS;
  const issues = [];

  if (!content || !content.trim()) {
    const crawlers = Object.fromEntries(crawlerList.map((name) => [name, 'unknown']));
    return {
      ok: false,
      hasSitemap: false,
      allowsSearchCrawlers: 'unknown',
      allowedCrawlers: [],
      blockedCrawlers: [],
      unknownCrawlers: [...crawlerList],
      crawlers,
      issues: ['robots.txt is missing or empty'],
    };
  }

  const parsed = parseRobotsTxt(content);
  const hasSitemap = parsed.sitemaps.some((url) => /^https:\/\/\S+$/i.test(url));
  const hasDefaultGroup = parsed.groups.some((g) => g.userAgents.includes('*'));

  if (!hasSitemap) {
    issues.push('robots.txt should declare an https:// Sitemap directive');
  }
  if (!hasDefaultGroup) {
    issues.push('robots.txt should include a default User-agent: * block');
  }
  for (const err of parsed.malformedLines) {
    issues.push(`robots.txt parse error: ${err}`);
  }
  for (const err of parsed.ambiguousLines) {
    issues.push(`robots.txt ambiguity: ${err}`);
  }

  const allowedCrawlers = [];
  const blockedCrawlers = [];
  const unknownCrawlers = [];
  const crawlers = {};

  for (const name of crawlerList) {
    const verdict = evaluateRobotsAccess(parsed, name, targetPath);
    if (verdict.allowed === true) {
      allowedCrawlers.push(name);
      crawlers[name] = 'allowed';
    } else if (verdict.allowed === false) {
      blockedCrawlers.push(name);
      crawlers[name] = 'blocked';
    } else {
      unknownCrawlers.push(name);
      crawlers[name] = 'unknown';
    }
  }

  let allowsSearchCrawlers;
  if (blockedCrawlers.length > 0) {
    allowsSearchCrawlers = false;
    issues.push(
      `robots.txt blocks search crawlers at ${targetPath}: ${blockedCrawlers.join(', ')}${
        hasSitemap ? ' (even though a Sitemap directive is declared)' : ''
      }`,
    );
  } else if (unknownCrawlers.length > 0) {
    allowsSearchCrawlers = 'unknown';
  } else {
    allowsSearchCrawlers = true;
  }

  if (
    unknownCrawlers.length > 0 &&
    parsed.malformedLines.length === 0 &&
    parsed.ambiguousLines.length === 0
  ) {
    issues.push(`robots.txt access cannot be determined for: ${unknownCrawlers.join(', ')}`);
  }

  return {
    ok: issues.length === 0,
    hasSitemap,
    allowsSearchCrawlers,
    allowedCrawlers,
    blockedCrawlers,
    unknownCrawlers,
    crawlers,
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
