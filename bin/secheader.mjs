#!/usr/bin/env node
/**
 * SecHeader — Zero-Dependency HTTP Security Headers, CSP, HSTS & Set-Cookie Auditor CLI & MCP Server
 * Web UI: https://secheader.mayleaf.dev
 * Remote MCP: https://secheader.mayleaf.dev/api/mcp
 * Registry ID: dev.mayleaf/secheader
 */

import dns from "node:dns/promises";
import net from "node:net";
import readline from "node:readline";

const VERSION = "0.1.0";
const PROTOCOL_VERSION = "2025-03-26";
const SITE_URL = "https://secheader.mayleaf.dev";
const PRO_KIT_URL = "https://secheader.mayleaf.dev/pro";
const REPO_URL = "https://github.com/mayleaf/secheader";
const FETCH_TIMEOUT_MS = 5000;
const MAX_REDIRECTS = 5;
const VALID_STACKS = new Set(["nextjs", "vercel", "nginx", "cloudflare", "apache"]);

class SsrfBlockedError extends Error {
  constructor(message) {
    super(message);
    this.name = "SsrfBlockedError";
    this.code = "SSRF_BLOCKED";
  }
}

class InvalidUrlError extends Error {
  constructor(message) {
    super(message);
    this.name = "InvalidUrlError";
    this.code = "INVALID_URL";
  }
}

function isPrivateIpv4(ip) {
  const parts = ip.split(".").map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b, c] = parts;
  if (a === 0) return true;
  if (a === 10) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && c === 0) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a >= 224) return true;
  return false;
}

function isPrivateIpv6(rawIp) {
  const ip = rawIp.toLowerCase().replace(/^\[|\]$/g, "").split("%")[0];
  if (
    ip === "::" ||
    ip === "::1" ||
    ip === "0:0:0:0:0:0:0:1" ||
    ip === "0:0:0:0:0:0:0:0"
  ) {
    return true;
  }
  const v4MappedDotted = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  if (v4MappedDotted) return isPrivateIpv4(v4MappedDotted[1]);
  const v4MappedHex = ip.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
  if (v4MappedHex) {
    const hi = parseInt(v4MappedHex[1], 16);
    const lo = parseInt(v4MappedHex[2], 16);
    return isPrivateIpv4(`${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`);
  }
  if (/^f[cd][0-9a-f]{2}:/i.test(ip)) return true;
  if (/^fe[89ab][0-9a-f]:/i.test(ip)) return true;
  if (/^ff[0-9a-f]{2}:/i.test(ip)) return true;
  return false;
}

function isBlockedIp(ip) {
  const cleaned = ip.replace(/^\[|\]$/g, "");
  const version = net.isIP(cleaned);
  if (version === 4) return isPrivateIpv4(cleaned);
  if (version === 6) return isPrivateIpv6(cleaned);
  return true;
}

function normalizeAndParseUrl(rawInput) {
  const trimmed = String(rawInput || "").trim();
  if (!trimmed) {
    throw new InvalidUrlError("Please provide a public website URL to scan.");
  }
  if (trimmed.length > 2048) {
    throw new InvalidUrlError("URL exceeds maximum allowed length (2048 chars).");
  }
  const withProtocol = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)
    ? trimmed
    : `https://${trimmed}`;

  let parsed;
  try {
    parsed = new URL(withProtocol);
  } catch {
    throw new InvalidUrlError(
      "Invalid URL format. Enter a public http:// or https:// website URL."
    );
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new SsrfBlockedError(
      `Unsupported URL protocol "${parsed.protocol}". Only http: and https: are allowed.`
    );
  }
  if (parsed.username || parsed.password) {
    throw new SsrfBlockedError("URLs containing embedded credentials are blocked.");
  }
  return parsed;
}

async function assertPublicTarget(parsed) {
  const rawHost = parsed.hostname.toLowerCase().replace(/\.+$/, "");
  if (!rawHost) throw new InvalidUrlError("URL hostname is empty.");

  if (
    rawHost === "localhost" ||
    rawHost.endsWith(".localhost") ||
    rawHost.endsWith(".local") ||
    rawHost.endsWith(".internal") ||
    rawHost.endsWith(".home.arpa") ||
    rawHost === "0.0.0.0" ||
    rawHost === "[::1]" ||
    rawHost === "::1" ||
    rawHost === "metadata.google.internal"
  ) {
    throw new SsrfBlockedError(
      `Blocked private or internal hostname "${rawHost}" (SSRF protection).`
    );
  }

  if (/^(0x[0-9a-f]+|\d+)$/i.test(rawHost)) {
    throw new SsrfBlockedError(
      `Blocked numeric IP host "${rawHost}" (SSRF protection).`
    );
  }

  const unwrappedHost = rawHost.replace(/^\[|\]$/g, "");
  if (net.isIP(unwrappedHost) !== 0) {
    if (isBlockedIp(unwrappedHost)) {
      throw new SsrfBlockedError(
        `Blocked private, loopback, link-local, or reserved IP "${unwrappedHost}" (SSRF protection).`
      );
    }
    return;
  }

  if (!rawHost.includes(".")) {
    throw new SsrfBlockedError(
      `Blocked non-public single-label hostname "${rawHost}" (SSRF protection).`
    );
  }

  let addresses;
  try {
    addresses = await dns.lookup(rawHost, { all: true, verbatim: true });
  } catch {
    throw new InvalidUrlError(
      `Could not resolve DNS for "${rawHost}". Check the domain name and try again.`
    );
  }
  if (!addresses.length) {
    throw new InvalidUrlError(`No DNS records found for "${rawHost}".`);
  }
  for (const record of addresses) {
    if (isBlockedIp(record.address)) {
      throw new SsrfBlockedError(
        `Hostname "${rawHost}" resolved to a private/reserved IP address (SSRF protection).`
      );
    }
  }
}

async function safeFetchHeaders(initialUrl) {
  const startedAt = Date.now();
  const redirectChain = [];
  let currentUrl = initialUrl;

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    await assertPublicTarget(currentUrl);
    const remainingMs = Math.max(800, FETCH_TIMEOUT_MS - (Date.now() - startedAt));
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), remainingMs);

    let res;
    try {
      res = await fetch(currentUrl.toString(), {
        method: "GET",
        redirect: "manual",
        signal: controller.signal,
        headers: {
          "User-Agent": `SecHeaderCLI/${VERSION} (+${SITE_URL})`,
          Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        },
      });
    } catch (err) {
      clearTimeout(timer);
      if (err && err.name === "AbortError") {
        throw new Error(
          `Target "${currentUrl.hostname}" timed out after ${FETCH_TIMEOUT_MS / 1000}s.`
        );
      }
      throw new Error(
        `Unable to reach "${currentUrl.hostname}": ${err instanceof Error ? err.message : "Network error"}`
      );
    } finally {
      clearTimeout(timer);
    }

    try {
      await res.body?.cancel();
    } catch {
      // ignore
    }

    const isRedirect = [301, 302, 303, 307, 308].includes(res.status);
    const location = res.headers.get("location");
    if (isRedirect && location) {
      if (hop === MAX_REDIRECTS) {
        throw new Error(`Exceeded maximum redirect hops (${MAX_REDIRECTS}).`);
      }
      redirectChain.push(`${res.status} -> ${currentUrl.toString()}`);
      let nextUrl;
      try {
        nextUrl = new URL(location, currentUrl);
      } catch {
        throw new Error("Target returned an invalid redirect Location header.");
      }
      if (nextUrl.protocol !== "http:" && nextUrl.protocol !== "https:") {
        throw new SsrfBlockedError(
          `Blocked redirect to non-HTTP protocol "${nextUrl.protocol}".`
        );
      }
      currentUrl = nextUrl;
      continue;
    }

    const rawCookies =
      typeof res.headers.getSetCookie === "function"
        ? res.headers.getSetCookie().filter(Boolean)
        : res.headers.get("set-cookie")
          ? [res.headers.get("set-cookie")]
          : [];

    const headerMap = new Map();
    res.headers.forEach((value, key) => {
      headerMap.set(key.toLowerCase(), value);
    });

    return {
      status: res.status,
      headerMap,
      rawCookies,
      finalUrl: currentUrl,
      redirectChain,
      fetchMs: Date.now() - startedAt,
    };
  }

  throw new Error("Redirect resolution failed.");
}

function gradeFromScore(score) {
  if (score >= 93) return "A+";
  if (score >= 85) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 45) return "D";
  return "F";
}

function auditCookies(rawCookies, isHttps) {
  if (!rawCookies.length) {
    return {
      items: [],
      score: 10,
      status: "pass",
      severity: "pass",
      detail:
        "No Set-Cookie headers were emitted on the unauthenticated initial GET request.",
    };
  }

  const items = rawCookies.map((raw) => {
    const parts = raw
      .split(";")
      .map((p) => p.trim())
      .filter(Boolean);
    const first = parts[0] || "unknown";
    const eqIdx = first.indexOf("=");
    const name = (eqIdx > 0 ? first.slice(0, eqIdx) : first).slice(0, 64);
    const attrs = parts.slice(1);

    let secure = false;
    let httpOnly = false;
    let sameSite = null;
    for (const attr of attrs) {
      const lower = attr.toLowerCase();
      if (lower === "secure") secure = true;
      else if (lower === "httponly") httpOnly = true;
      else if (lower.startsWith("samesite=")) {
        sameSite = attr.slice("samesite=".length).trim();
      }
    }

    const issues = [];
    if (!secure) issues.push("Missing Secure flag");
    if (!httpOnly) issues.push("Missing HttpOnly flag");
    if (!sameSite) issues.push("Missing SameSite attribute");
    else if (sameSite.toLowerCase() === "none" && !secure) {
      issues.push("SameSite=None requires Secure flag");
    }

    let status = "pass";
    if (!secure || !isHttps) status = "fail";
    else if (!httpOnly || !sameSite) status = "warn";

    return { name, secure, httpOnly, sameSite, issues, status };
  });

  const failedCookies = items.filter((c) => c.status === "fail").length;
  const warnedCookies = items.filter((c) => c.status === "warn").length;
  let score = 10;
  if (failedCookies > 0) score = Math.max(0, 10 - failedCookies * 5 - warnedCookies * 2);
  else if (warnedCookies > 0) score = Math.max(4, 10 - warnedCookies * 2);

  const status = failedCookies > 0 ? "fail" : warnedCookies > 0 ? "warn" : "pass";
  const severity = failedCookies > 0 ? "high" : warnedCookies > 0 ? "medium" : "pass";
  const detail =
    status === "pass"
      ? `All ${items.length} Set-Cookie header(s) include Secure, HttpOnly, and SameSite.`
      : `Inspected ${items.length} cookie(s): ${failedCookies} missing Secure, ${warnedCookies} missing HttpOnly or SameSite.`;

  return { items, score, status, severity, detail };
}

function evaluateHeaders({
  requestedUrl,
  finalUrl,
  httpStatus,
  redirectChain,
  fetchMs,
  headerMap,
  rawCookies,
}) {
  const get = (name) => (headerMap.get(name.toLowerCase()) || "").trim();
  const isHttps = finalUrl.protocol === "https:";
  const checks = [];

  // 1. HSTS (16 pts)
  const hsts = get("strict-transport-security");
  if (!isHttps) {
    checks.push({
      id: "hsts",
      headerName: "Strict-Transport-Security",
      status: "fail",
      severity: "critical",
      score: 0,
      maxScore: 16,
      observedValue: hsts || "(HTTP only — no TLS)",
      detail: "Final URL served over plaintext HTTP.",
      recommendation:
        "Redirect HTTP to HTTPS (301/308) and set Strict-Transport-Security: max-age=63072000; includeSubDomains; preload.",
    });
  } else if (!hsts) {
    checks.push({
      id: "hsts",
      headerName: "Strict-Transport-Security",
      status: "fail",
      severity: "high",
      score: 0,
      maxScore: 16,
      observedValue: "(Missing)",
      detail: "Strict-Transport-Security header is missing.",
      recommendation:
        "Set Strict-Transport-Security: max-age=63072000; includeSubDomains; preload.",
    });
  } else {
    const maxAgeMatch = hsts.match(/max-age\s*=\s*(\d+)/i);
    const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : 0;
    const hasSubDomains = /includesubdomains/i.test(hsts);
    const hasPreload = /preload/i.test(hsts);
    if (maxAge >= 31536000 && hasSubDomains && hasPreload) {
      checks.push({
        id: "hsts",
        headerName: "Strict-Transport-Security",
        status: "pass",
        severity: "pass",
        score: 16,
        maxScore: 16,
        observedValue: hsts,
        detail: `Strong HSTS active (max-age=${maxAge}s, includeSubDomains, preload).`,
        recommendation: "Maintain HSTS preload across all subdomains.",
      });
    } else if (maxAge >= 31536000) {
      const missing = [];
      if (!hasSubDomains) missing.push("includeSubDomains");
      if (!hasPreload) missing.push("preload");
      checks.push({
        id: "hsts",
        headerName: "Strict-Transport-Security",
        status: hasSubDomains ? "pass" : "warn",
        severity: hasSubDomains ? "pass" : "low",
        score: hasSubDomains ? 14 : 11,
        maxScore: 16,
        observedValue: hsts,
        detail: `HSTS meets 1-year max-age, missing: ${missing.join(", ")}.`,
        recommendation: `Append ${missing.join("; ")} once all subdomains support HTTPS.`,
      });
    } else {
      checks.push({
        id: "hsts",
        headerName: "Strict-Transport-Security",
        status: "warn",
        severity: "medium",
        score: 6,
        maxScore: 16,
        observedValue: hsts,
        detail: `HSTS max-age (${maxAge}s) is below 31536000s (1 year).`,
        recommendation:
          "Increase max-age to 63072000 with includeSubDomains; preload.",
      });
    }
  }

  // 2. CSP (18 pts)
  const csp = get("content-security-policy");
  const cspReportOnly = get("content-security-policy-report-only");
  if (!csp && !cspReportOnly) {
    checks.push({
      id: "csp",
      headerName: "Content-Security-Policy",
      status: "fail",
      severity: "critical",
      score: 0,
      maxScore: 18,
      observedValue: "(Missing)",
      detail: "No Content-Security-Policy header detected.",
      recommendation:
        "Roll out Content-Security-Policy-Report-Only first, then enforce strict CSP with nonces or hashes.",
    });
  } else if (!csp && cspReportOnly) {
    checks.push({
      id: "csp",
      headerName: "Content-Security-Policy",
      status: "warn",
      severity: "high",
      score: 6,
      maxScore: 18,
      observedValue: `[Report-Only] ${cspReportOnly.slice(0, 120)}`,
      detail: "Only Content-Security-Policy-Report-Only is set (not enforcing).",
      recommendation:
        "Promote validated directives to enforced Content-Security-Policy.",
    });
  } else {
    const hasUnsafeInline = /'unsafe-inline'/i.test(csp);
    const hasUnsafeEval = /'unsafe-eval'/i.test(csp);
    const hasWildcard =
      /(?:^|;)\s*(?:default-src|script-src)\s+[^;]*(?:\s|^)\*(?:\s|;|$)/i.test(csp);
    const warnings = [];
    if (hasUnsafeInline) warnings.push("'unsafe-inline'");
    if (hasUnsafeEval) warnings.push("'unsafe-eval'");
    if (hasWildcard) warnings.push("wildcard '*'");
    if (!warnings.length) {
      checks.push({
        id: "csp",
        headerName: "Content-Security-Policy",
        status: "pass",
        severity: "pass",
        score: 18,
        maxScore: 18,
        observedValue: csp.length > 180 ? `${csp.slice(0, 180)}...` : csp,
        detail: "Enforced strict CSP without unsafe-inline, unsafe-eval, or wildcard scripts.",
        recommendation: "Maintain per-request nonces and CSP violation reporting.",
      });
    } else {
      const penalty =
        (hasUnsafeEval ? 4 : 0) + (hasUnsafeInline ? 3 : 0) + (hasWildcard ? 4 : 0);
      checks.push({
        id: "csp",
        headerName: "Content-Security-Policy",
        status: "warn",
        severity: hasUnsafeEval || hasWildcard ? "high" : "medium",
        score: Math.max(8, 18 - penalty),
        maxScore: 18,
        observedValue: csp.length > 180 ? `${csp.slice(0, 180)}...` : csp,
        detail: `CSP is enforced, but allows ${warnings.join(", ")}.`,
        recommendation:
          "Replace 'unsafe-inline'/'unsafe-eval' with per-request nonces or SHA-256 hashes.",
      });
    }
  }

  // 3. Clickjacking (10 pts)
  const xfo = get("x-frame-options");
  const frameAncestors =
    csp.match(/(?:^|;)\s*frame-ancestors\s+([^;]+)/i)?.[1]?.trim() || "";
  if (/^(deny|sameorigin)$/i.test(xfo) || (frameAncestors && !/^\*$/.test(frameAncestors))) {
    checks.push({
      id: "clickjacking",
      headerName: "X-Frame-Options / frame-ancestors",
      status: "pass",
      severity: "pass",
      score: 10,
      maxScore: 10,
      observedValue: [
        xfo ? `X-Frame-Options: ${xfo}` : "",
        frameAncestors ? `frame-ancestors ${frameAncestors}` : "",
      ]
        .filter(Boolean)
        .join(" | "),
      detail: "Framing is restricted against clickjacking.",
      recommendation: "Keep both frame-ancestors 'none' and X-Frame-Options: DENY.",
    });
  } else if (xfo || frameAncestors) {
    checks.push({
      id: "clickjacking",
      headerName: "X-Frame-Options / frame-ancestors",
      status: "warn",
      severity: "medium",
      score: 4,
      maxScore: 10,
      observedValue: xfo || `frame-ancestors ${frameAncestors}`,
      detail: "Clickjacking policy is deprecated or overly permissive.",
      recommendation: "Set X-Frame-Options: DENY and CSP frame-ancestors 'none'.",
    });
  } else {
    checks.push({
      id: "clickjacking",
      headerName: "X-Frame-Options / frame-ancestors",
      status: "fail",
      severity: "high",
      score: 0,
      maxScore: 10,
      observedValue: "(Missing)",
      detail: "Neither X-Frame-Options nor CSP frame-ancestors is set.",
      recommendation: "Set X-Frame-Options: DENY and CSP frame-ancestors 'none'.",
    });
  }

  // 4. X-Content-Type-Options (10 pts)
  const xcto = get("x-content-type-options");
  if (xcto.toLowerCase() === "nosniff") {
    checks.push({
      id: "xcto",
      headerName: "X-Content-Type-Options",
      status: "pass",
      severity: "pass",
      score: 10,
      maxScore: 10,
      observedValue: xcto,
      detail: "MIME sniffing is disabled (nosniff).",
      recommendation: "Keep X-Content-Type-Options: nosniff on all responses.",
    });
  } else {
    checks.push({
      id: "xcto",
      headerName: "X-Content-Type-Options",
      status: "fail",
      severity: "medium",
      score: 0,
      maxScore: 10,
      observedValue: xcto || "(Missing)",
      detail: "X-Content-Type-Options: nosniff is missing.",
      recommendation: "Emit X-Content-Type-Options: nosniff on every response.",
    });
  }

  // 5. Referrer-Policy (8 pts)
  const referrerPolicy = get("referrer-policy");
  const strongReferrers = new Set([
    "no-referrer",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
  ]);
  const tokens = referrerPolicy
    .toLowerCase()
    .split(",")
    .map((t) => t.trim())
    .filter(Boolean);
  const effectiveReferrer = tokens[tokens.length - 1] || "";
  if (strongReferrers.has(effectiveReferrer)) {
    checks.push({
      id: "referrer-policy",
      headerName: "Referrer-Policy",
      status: "pass",
      severity: "pass",
      score: 8,
      maxScore: 8,
      observedValue: referrerPolicy,
      detail: `Privacy-safe Referrer-Policy ("${effectiveReferrer}").`,
      recommendation: "Keep strict-origin-when-cross-origin or no-referrer.",
    });
  } else if (effectiveReferrer && effectiveReferrer !== "unsafe-url") {
    checks.push({
      id: "referrer-policy",
      headerName: "Referrer-Policy",
      status: "warn",
      severity: "low",
      score: 5,
      maxScore: 8,
      observedValue: referrerPolicy,
      detail: `Referrer-Policy ("${effectiveReferrer}") can be tightened.`,
      recommendation: "Upgrade to strict-origin-when-cross-origin or no-referrer.",
    });
  } else {
    checks.push({
      id: "referrer-policy",
      headerName: "Referrer-Policy",
      status: "fail",
      severity: "medium",
      score: 0,
      maxScore: 8,
      observedValue: referrerPolicy || "(Missing)",
      detail:
        effectiveReferrer === "unsafe-url"
          ? "Referrer-Policy is unsafe-url (leaks full URLs)."
          : "Referrer-Policy header is missing.",
      recommendation: "Set Referrer-Policy: strict-origin-when-cross-origin.",
    });
  }

  // 6. Permissions-Policy (8 pts)
  const permissionsPolicy = get("permissions-policy");
  const featurePolicy = get("feature-policy");
  if (permissionsPolicy) {
    checks.push({
      id: "permissions-policy",
      headerName: "Permissions-Policy",
      status: "pass",
      severity: "pass",
      score: 8,
      maxScore: 8,
      observedValue:
        permissionsPolicy.length > 140
          ? `${permissionsPolicy.slice(0, 140)}...`
          : permissionsPolicy,
      detail: "Permissions-Policy restricts sensitive browser APIs.",
      recommendation: "Keep unused features explicitly disabled.",
    });
  } else if (featurePolicy) {
    checks.push({
      id: "permissions-policy",
      headerName: "Permissions-Policy",
      status: "warn",
      severity: "low",
      score: 4,
      maxScore: 8,
      observedValue: `[Legacy Feature-Policy] ${featurePolicy.slice(0, 100)}`,
      detail: "Deprecated Feature-Policy detected instead of Permissions-Policy.",
      recommendation:
        "Migrate to Permissions-Policy: camera=(), microphone=(), geolocation=().",
    });
  } else {
    checks.push({
      id: "permissions-policy",
      headerName: "Permissions-Policy",
      status: "fail",
      severity: "low",
      score: 0,
      maxScore: 8,
      observedValue: "(Missing)",
      detail: "Permissions-Policy header is missing.",
      recommendation:
        "Set Permissions-Policy: camera=(), microphone=(), geolocation=(), browsing-topics=().",
    });
  }

  // 7. COOP & CORP (8 pts)
  const coop = get("cross-origin-opener-policy");
  const corp = get("cross-origin-resource-policy");
  const validCoop = /^(same-origin|same-origin-allow-popups)$/i.test(coop);
  const validCorp = /^(same-origin|same-site|cross-origin)$/i.test(corp);
  if (validCoop && validCorp) {
    checks.push({
      id: "coop-corp",
      headerName: "COOP & CORP",
      status: "pass",
      severity: "pass",
      score: 8,
      maxScore: 8,
      observedValue: `COOP: ${coop} | CORP: ${corp}`,
      detail: "Cross-Origin-Opener-Policy and Cross-Origin-Resource-Policy are configured.",
      recommendation: "Keep COOP/CORP aligned with popup requirements.",
    });
  } else if (validCoop || validCorp) {
    checks.push({
      id: "coop-corp",
      headerName: "COOP & CORP",
      status: "warn",
      severity: "low",
      score: 4,
      maxScore: 8,
      observedValue: `${coop ? `COOP: ${coop}` : "COOP: (Missing)"} | ${corp ? `CORP: ${corp}` : "CORP: (Missing)"}`,
      detail: `Only ${validCoop ? "COOP" : "CORP"} is set.`,
      recommendation:
        "Set both Cross-Origin-Opener-Policy and Cross-Origin-Resource-Policy.",
    });
  } else {
    checks.push({
      id: "coop-corp",
      headerName: "COOP & CORP",
      status: "fail",
      severity: "medium",
      score: 0,
      maxScore: 8,
      observedValue: "(Both missing)",
      detail: "COOP and CORP headers are missing.",
      recommendation:
        "Set Cross-Origin-Opener-Policy: same-origin and Cross-Origin-Resource-Policy: same-site.",
    });
  }

  // 8. CORS (6 pts)
  const acao = get("access-control-allow-origin");
  const acac = get("access-control-allow-credentials").toLowerCase() === "true";
  if (acao === "*" && acac) {
    checks.push({
      id: "cors",
      headerName: "Access-Control-Allow-Origin",
      status: "fail",
      severity: "critical",
      score: 0,
      maxScore: 6,
      observedValue: "ACAO: * | Allow-Credentials: true",
      detail: "Dangerous wildcard CORS paired with Allow-Credentials: true.",
      recommendation: "Whitelist explicit trusted origins; never pair '*' with credentials.",
    });
  } else if (acao === "*") {
    checks.push({
      id: "cors",
      headerName: "Access-Control-Allow-Origin",
      status: "warn",
      severity: "low",
      score: 3,
      maxScore: 6,
      observedValue: "Access-Control-Allow-Origin: *",
      detail: "Wildcard CORS exposed on the primary document.",
      recommendation: "Restrict Access-Control-Allow-Origin to trusted origins.",
    });
  } else {
    checks.push({
      id: "cors",
      headerName: "Access-Control-Allow-Origin",
      status: "pass",
      severity: "pass",
      score: 6,
      maxScore: 6,
      observedValue: acao || "(Same-Origin default)",
      detail: "No unsafe wildcard CORS + credentials exposure detected.",
      recommendation: "Keep explicit origin allowlists for authenticated APIs.",
    });
  }

  // 9. Info-Leak Headers (6 pts)
  const serverHeader = get("server");
  const xPoweredBy = get("x-powered-by");
  const xAspNet = get("x-aspnet-version");
  const xAspNetMvc = get("x-aspnetmvc-version");
  const leaks = [];
  if (/\d+\.\d+/.test(serverHeader)) leaks.push(`Server: ${serverHeader}`);
  if (xPoweredBy) leaks.push(`X-Powered-By: ${xPoweredBy}`);
  if (xAspNet) leaks.push(`X-AspNet-Version: ${xAspNet}`);
  if (xAspNetMvc) leaks.push(`X-AspNetMvc-Version: ${xAspNetMvc}`);
  if (!leaks.length) {
    checks.push({
      id: "info-leak",
      headerName: "Server / X-Powered-By",
      status: "pass",
      severity: "pass",
      score: 6,
      maxScore: 6,
      observedValue: serverHeader ? `Server: ${serverHeader} (no version)` : "(No version leaks)",
      detail: "No explicit server version or framework leak headers exposed.",
      recommendation: "Keep poweredByHeader: false and server_tokens off.",
    });
  } else {
    checks.push({
      id: "info-leak",
      headerName: "Server / X-Powered-By",
      status: leaks.length > 1 ? "fail" : "warn",
      severity: leaks.length > 1 ? "medium" : "low",
      score: leaks.length > 1 ? 0 : 3,
      maxScore: 6,
      observedValue: leaks.join(" | "),
      detail: `Exposed version/framework banner(s): ${leaks.join(", ")}.`,
      recommendation: "Remove X-Powered-By and suppress Server software versions.",
    });
  }

  // 10. Set-Cookie (10 pts)
  const cookieAudit = auditCookies(rawCookies, isHttps);
  checks.push({
    id: "cookies",
    headerName: "Set-Cookie",
    status: cookieAudit.status,
    severity: cookieAudit.severity,
    score: cookieAudit.score,
    maxScore: 10,
    observedValue:
      cookieAudit.items.length === 0
        ? "(0 cookies on initial GET)"
        : cookieAudit.items
            .map(
              (c) =>
                `${c.name} [${[
                  c.secure ? "Secure" : "NO-Secure",
                  c.httpOnly ? "HttpOnly" : "NO-HttpOnly",
                  c.sameSite ? `SameSite=${c.sameSite}` : "NO-SameSite",
                ].join(", ")}]`
            )
            .slice(0, 3)
            .join(" | "),
    detail: cookieAudit.detail,
    recommendation:
      "Set Secure, HttpOnly, and SameSite=Lax (or Strict) on all session cookies.",
  });

  const score = Math.max(
    0,
    Math.min(
      100,
      checks.reduce((acc, c) => acc + c.score, 0)
    )
  );
  const grade = gradeFromScore(score);
  const severityRank = { critical: 0, high: 1, medium: 2, low: 3 };
  const topFixes = checks
    .filter((c) => c.status !== "pass" && c.severity !== "pass")
    .map((c) => ({
      id: c.id,
      severity: c.severity,
      impactPoints: c.maxScore - c.score,
      headerName: c.headerName,
      action: c.recommendation,
    }))
    .sort((a, b) => severityRank[a.severity] - severityRank[b.severity] || b.impactPoints - a.impactPoints);

  return {
    requestedUrl,
    finalUrl: finalUrl.toString(),
    hostname: finalUrl.hostname,
    httpStatus,
    redirectChain,
    fetchMs,
    scannedAt: new Date().toISOString(),
    score,
    grade,
    summary: {
      passed: checks.filter((c) => c.status === "pass").length,
      warnings: checks.filter((c) => c.status === "warn").length,
      failed: checks.filter((c) => c.status === "fail").length,
      cookiesInspected: cookieAudit.items.length,
      cookiesInsecure: cookieAudit.items.filter((c) => c.status !== "pass").length,
    },
    missingHeaders: checks.filter((c) => c.status === "fail").map((c) => c.headerName),
    warningHeaders: checks.filter((c) => c.status === "warn").map((c) => c.headerName),
    checks,
    cookies: cookieAudit.items,
    topFixes,
    url: SITE_URL,
    proKitUrl: PRO_KIT_URL,
  };
}

async function runLiveAudit(rawUrl) {
  const parsed = normalizeAndParseUrl(rawUrl);
  const fetched = await safeFetchHeaders(parsed);
  return evaluateHeaders({
    requestedUrl: rawUrl.trim(),
    finalUrl: fetched.finalUrl,
    httpStatus: fetched.status,
    redirectChain: fetched.redirectChain,
    fetchMs: fetched.fetchMs,
    headerMap: fetched.headerMap,
    rawCookies: fetched.rawCookies,
  });
}

function runSampleAudit() {
  const sampleUrl = new URL("https://sample-saas.example.com/");
  const headerMap = new Map([
    ["strict-transport-security", "max-age=31536000; includeSubDomains"],
    ["x-frame-options", "SAMEORIGIN"],
    ["x-content-type-options", "nosniff"],
    ["referrer-policy", "strict-origin-when-cross-origin"],
    ["server", "nginx/1.24.0"],
    ["x-powered-by", "Express"],
  ]);
  const rawCookies = [
    "session_id=redacted; Path=/; HttpOnly",
    "csrf_token=redacted; Path=/; Secure; SameSite=Lax",
  ];
  return evaluateHeaders({
    requestedUrl: "https://sample-saas.example.com/",
    finalUrl: sampleUrl,
    httpStatus: 200,
    redirectChain: [],
    fetchMs: 42,
    headerMap,
    rawCookies,
  });
}

function sanitizeDomain(rawDomain) {
  if (!rawDomain || typeof rawDomain !== "string") return "example.com";
  const cleaned = rawDomain
    .trim()
    .replace(/^https?:\/\//i, "")
    .replace(/\/.*$/, "")
    .replace(/:\d+$/, "")
    .toLowerCase()
    .replace(/[^a-z0-9.-]/g, "");
  return cleaned && cleaned.includes(".") ? cleaned.slice(0, 128) : "example.com";
}

function generateStackConfig({ stack, domain, strictCsp = true }) {
  if (!VALID_STACKS.has(stack)) {
    throw new Error(
      `Unsupported stack "${stack}". Expected one of: nextjs, vercel, nginx, cloudflare, apache.`
    );
  }
  const host = sanitizeDomain(domain);
  const cspValue = strictCsp
    ? "default-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; script-src 'self' 'strict-dynamic'; style-src 'self'; img-src 'self' data: https:; font-src 'self' data: https:; connect-src 'self' https:; upgrade-insecure-requests"
    : "default-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self' data: https:; connect-src 'self' https:; upgrade-insecure-requests";
  const hstsValue = "max-age=63072000; includeSubDomains; preload";
  const permissionsValue =
    "camera=(), microphone=(), geolocation=(), browsing-topics=(), payment=()";
  const note = strictCsp
    ? `Strict A+ CSP + OWASP Security Headers for ${host}`
    : `Baseline A+ OWASP Security Headers for ${host}`;

  const headers = {
    "Strict-Transport-Security": hstsValue,
    "Content-Security-Policy": cspValue,
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": permissionsValue,
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
  };

  const configs = {
    nextjs: {
      filename: "next.config.ts",
      language: "ts",
      config: `// next.config.ts — ${note}
import type { NextConfig } from "next";

const securityHeaders = [
  { key: "Strict-Transport-Security", value: "${hstsValue}" },
  { key: "Content-Security-Policy", value: "${cspValue}" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  { key: "Permissions-Policy", value: "${permissionsValue}" },
  { key: "Cross-Origin-Opener-Policy", value: "same-origin" },
  { key: "Cross-Origin-Resource-Policy", value: "same-origin" },
];

const nextConfig: NextConfig = {
  poweredByHeader: false,
  async headers() {
    return [{ source: "/(.*)", headers: securityHeaders }];
  },
};

export default nextConfig;`,
    },
    vercel: {
      filename: "vercel.json",
      language: "json",
      config: `{
  "headers": [
    {
      "source": "/(.*)",
      "headers": [
        { "key": "Strict-Transport-Security", "value": "${hstsValue}" },
        { "key": "Content-Security-Policy", "value": "${cspValue}" },
        { "key": "X-Frame-Options", "value": "DENY" },
        { "key": "X-Content-Type-Options", "value": "nosniff" },
        { "key": "Referrer-Policy", "value": "strict-origin-when-cross-origin" },
        { "key": "Permissions-Policy", "value": "${permissionsValue}" },
        { "key": "Cross-Origin-Opener-Policy", "value": "same-origin" },
        { "key": "Cross-Origin-Resource-Policy", "value": "same-origin" }
      ]
    }
  ]
}`,
    },
    nginx: {
      filename: `/etc/nginx/conf.d/${host}.conf`,
      language: "nginx",
      config: `# /etc/nginx/conf.d/${host}.conf — ${note}
server_tokens off;

server {
    listen 443 ssl http2;
    server_name ${host};

    proxy_hide_header X-Powered-By;
    proxy_hide_header X-AspNet-Version;

    add_header Strict-Transport-Security "${hstsValue}" always;
    add_header Content-Security-Policy "${cspValue}" always;
    add_header X-Frame-Options "DENY" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
    add_header Permissions-Policy "${permissionsValue}" always;
    add_header Cross-Origin-Opener-Policy "same-origin" always;
    add_header Cross-Origin-Resource-Policy "same-origin" always;

    proxy_cookie_flags ~ secure httponly samesite=lax;
}`,
    },
    cloudflare: {
      filename: "cloudflare-security-headers-worker.ts",
      language: "ts",
      config: `// Cloudflare Worker — ${note}
export default {
  async fetch(request: Request): Promise<Response> {
    const originRes = await fetch(request);
    const headers = new Headers(originRes.headers);

    headers.set("Strict-Transport-Security", "${hstsValue}");
    headers.set("Content-Security-Policy", "${cspValue}");
    headers.set("X-Frame-Options", "DENY");
    headers.set("X-Content-Type-Options", "nosniff");
    headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
    headers.set("Permissions-Policy", "${permissionsValue}");
    headers.set("Cross-Origin-Opener-Policy", "same-origin");
    headers.set("Cross-Origin-Resource-Policy", "same-origin");
    headers.delete("X-Powered-By");
    headers.delete("Server");

    return new Response(originRes.body, {
      status: originRes.status,
      statusText: originRes.statusText,
      headers,
    });
  },
};`,
    },
    apache: {
      filename: ".htaccess",
      language: "apache",
      config: `# .htaccess (mod_headers) — ${note}
ServerSignature Off

<IfModule mod_headers.c>
  Header always unset X-Powered-By
  Header always unset X-AspNet-Version
  Header always set Strict-Transport-Security "${hstsValue}"
  Header always set Content-Security-Policy "${cspValue}"
  Header always set X-Frame-Options "DENY"
  Header always set X-Content-Type-Options "nosniff"
  Header always set Referrer-Policy "strict-origin-when-cross-origin"
  Header always set Permissions-Policy "${permissionsValue}"
  Header always set Cross-Origin-Opener-Policy "same-origin"
  Header always set Cross-Origin-Resource-Policy "same-origin"
  Header always edit Set-Cookie (.*) "$1; Secure; HttpOnly; SameSite=Lax"
</IfModule>`,
    },
  };

  return {
    stack,
    domain: host,
    strictCsp,
    ...configs[stack],
    headers,
    proKitUrl: PRO_KIT_URL,
  };
}

function formatAuditReport(result) {
  const statusTag = { pass: "PASS", warn: "WARN", fail: "FAIL" };
  const lines = [
    `SecHeader v${VERSION} — ${result.hostname} | Grade ${result.grade} (${result.score}/100)`,
    `Final URL : ${result.finalUrl} (HTTP ${result.httpStatus}, ${result.fetchMs}ms)`,
    `Summary   : ${result.summary.passed} passed, ${result.summary.warnings} warnings, ${result.summary.failed} failed`,
    "",
    "10-Check Breakdown:",
  ];

  for (const check of result.checks) {
    lines.push(
      `  [${statusTag[check.status]}] ${check.headerName.padEnd(34)} ${String(check.score).padStart(2)}/${String(check.maxScore).padEnd(2)}  ${check.observedValue}`
    );
  }

  if (result.cookies.length > 0) {
    lines.push("", "Set-Cookie Audit:");
    for (const c of result.cookies) {
      lines.push(
        `  [${statusTag[c.status]}] ${c.name} (Secure=${c.secure}, HttpOnly=${c.httpOnly}, SameSite=${c.sameSite || "missing"})`
      );
    }
  }

  if (result.topFixes.length > 0) {
    lines.push("", "Top Prioritized Fixes:");
    result.topFixes.slice(0, 5).forEach((fix, i) => {
      lines.push(
        `  ${i + 1}. [${fix.severity.toUpperCase()}] ${fix.headerName} (-${fix.impactPoints} pts): ${fix.action}`
      );
    });
  }

  lines.push(
    "",
    `Web Scanner & Badges: ${SITE_URL}`,
    `Pro Hardening Kit   : ${PRO_KIT_URL}`
  );
  return lines.join("\n");
}

function formatAuditMarkdown(result) {
  const rows = result.checks
    .map(
      (c) =>
        `| ${c.headerName} | ${c.status.toUpperCase()} | ${c.score}/${c.maxScore} | ${c.observedValue.replace(/\|/g, "\\|").slice(0, 90)} |`
    )
    .join("\n");
  const fixes = result.topFixes.length
    ? result.topFixes
        .slice(0, 5)
        .map((f, i) => `${i + 1}. **[${f.severity.toUpperCase()}] ${f.headerName}** (-${f.impactPoints} pts): ${f.action}`)
        .join("\n")
    : "- All 10 OWASP controls passed.";

  return [
    `# SecHeader Audit: ${result.hostname} — Grade ${result.grade} (${result.score}/100)`,
    "",
    `- **Final URL:** ${result.finalUrl} (HTTP ${result.httpStatus}, ${result.fetchMs}ms)`,
    `- **Summary:** ${result.summary.passed} passed · ${result.summary.warnings} warnings · ${result.summary.failed} failed`,
    `- **Missing Headers:** ${result.missingHeaders.length ? result.missingHeaders.join(", ") : "None"}`,
    "",
    "| Header / Control | Status | Score | Observed |",
    "| :--- | :--- | :--- | :--- |",
    rows,
    "",
    "## Top Fixes",
    fixes,
    "",
    `Interactive scanner & badges: ${SITE_URL} | Pro Kit: ${PRO_KIT_URL}`,
  ].join("\n");
}

const MCP_TOOLS = [
  {
    name: "audit_security_headers",
    description:
      "Audit any live public HTTPS/HTTP URL's 10 OWASP HTTP security headers and Set-Cookie flags with SSRF protection.",
    inputSchema: {
      type: "object",
      properties: {
        url: {
          type: "string",
          description: "Public website URL to audit (e.g. https://secheader.mayleaf.dev).",
        },
      },
      required: ["url"],
      additionalProperties: false,
    },
  },
  {
    name: "generate_security_headers_config",
    description:
      "Generate ready-to-paste hardened CSP, HSTS, X-Frame-Options, Referrer-Policy, Permissions-Policy, and COOP/CORP config for Next.js, Vercel, Nginx, Cloudflare, or Apache.",
    inputSchema: {
      type: "object",
      properties: {
        stack: {
          type: "string",
          enum: ["nextjs", "vercel", "nginx", "cloudflare", "apache"],
        },
        domain: {
          type: "string",
          description: "Optional hostname to embed in config comments and server directives.",
        },
        strict_csp: {
          type: "boolean",
          description: "Emit strict CSP without unsafe-inline (default: true).",
        },
      },
      required: ["stack"],
      additionalProperties: false,
    },
  },
];

function startStdioMcpServer() {
  const rl = readline.createInterface({
    input: process.stdin,
    crlfDelay: Infinity,
  });

  const writeMsg = (payload) => {
    process.stdout.write(`${JSON.stringify(payload)}\n`);
  };

  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;

    let req;
    try {
      req = JSON.parse(trimmed);
    } catch {
      writeMsg({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: "Parse error: invalid JSON." },
      });
      return;
    }

    if (!req || typeof req !== "object" || req.jsonrpc !== "2.0" || typeof req.method !== "string") {
      writeMsg({
        jsonrpc: "2.0",
        id: req?.id ?? null,
        error: { code: -32600, message: "Invalid Request." },
      });
      return;
    }

    const id = req.id ?? null;
    const method = req.method;
    const params = req.params && typeof req.params === "object" ? req.params : {};

    if (method === "notifications/initialized" || method.startsWith("notifications/")) {
      return;
    }

    if (method === "initialize") {
      writeMsg({
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: PROTOCOL_VERSION,
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: "secheader", version: VERSION },
          instructions: `SecHeader audits live HTTP security headers & Set-Cookie flags and generates hardened stack configs. Web UI: ${SITE_URL} | Repo: ${REPO_URL}`,
        },
      });
      return;
    }

    if (method === "ping") {
      writeMsg({ jsonrpc: "2.0", id, result: {} });
      return;
    }

    if (method === "tools/list") {
      writeMsg({ jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } });
      return;
    }

    if (method === "tools/call") {
      const name = params.name;
      const args = params.arguments && typeof params.arguments === "object" ? params.arguments : {};

      if (name === "audit_security_headers") {
        if (typeof args.url !== "string" || !args.url.trim()) {
          writeMsg({
            jsonrpc: "2.0",
            id,
            error: { code: -32602, message: 'Invalid params: "url" string required.' },
          });
          return;
        }
        try {
          const result = await runLiveAudit(args.url);
          writeMsg({
            jsonrpc: "2.0",
            id,
            result: {
              content: [
                { type: "text", text: formatAuditMarkdown(result) },
                { type: "text", text: JSON.stringify(result, null, 2) },
              ],
              structuredContent: result,
              isError: false,
            },
          });
        } catch (err) {
          writeMsg({
            jsonrpc: "2.0",
            id,
            result: {
              content: [
                {
                  type: "text",
                  text: `Audit failed: ${err instanceof Error ? err.message : String(err)}`,
                },
              ],
              isError: true,
            },
          });
        }
        return;
      }

      if (name === "generate_security_headers_config") {
        if (typeof args.stack !== "string" || !VALID_STACKS.has(args.stack)) {
          writeMsg({
            jsonrpc: "2.0",
            id,
            error: {
              code: -32602,
              message: 'Invalid params: "stack" must be nextjs, vercel, nginx, cloudflare, or apache.',
            },
          });
          return;
        }
        const generated = generateStackConfig({
          stack: args.stack,
          domain: typeof args.domain === "string" ? args.domain : undefined,
          strictCsp: typeof args.strict_csp === "boolean" ? args.strict_csp : true,
        });
        const md = [
          `# SecHeader Hardened Config — ${generated.stack} (${generated.domain})`,
          "",
          `\`\`\`${generated.language}`,
          generated.config,
          "```",
          "",
          `Pro Hardening Kit (Nonce CSP middleware, CI gate, SOC 2 & ISMS-P docs): ${PRO_KIT_URL}`,
        ].join("\n");

        writeMsg({
          jsonrpc: "2.0",
          id,
          result: {
            content: [
              { type: "text", text: md },
              { type: "text", text: JSON.stringify(generated, null, 2) },
            ],
            structuredContent: generated,
            isError: false,
          },
        });
        return;
      }

      writeMsg({
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: `Unknown tool: ${String(name)}` },
      });
      return;
    }

    writeMsg({
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Method not found: ${method}` },
    });
  });
}

function printHelp() {
  console.log(`SecHeader v${VERSION} — Zero-Dependency HTTP Security Headers & Set-Cookie Auditor

Usage:
  secheader <url> [--json]
  secheader --sample [--json]
  secheader --stack <nextjs|vercel|nginx|cloudflare|apache> [--domain <host>] [--no-strict-csp] [--json]
  secheader --mcp

Options:
  --sample             Run an instant offline sample security-header audit
  --json               Output machine-readable JSON
  --stack <name>       Print hardened config (nextjs, vercel, nginx, cloudflare, apache)
  --domain <host>      Domain to embed in generated stack config (default: example.com)
  --no-strict-csp      Use compatibility CSP instead of strict CSP
  --mcp                Run as a stdio JSON-RPC 2.0 MCP server
  -v, --version        Show CLI version
  -h, --help           Show this help text

Web Scanner  : ${SITE_URL}
Remote MCP   : ${SITE_URL}/api/mcp
Registry ID  : dev.mayleaf/secheader
Pro Kit      : ${PRO_KIT_URL}`);
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes("-h") || args.includes("--help")) {
    printHelp();
    return;
  }
  if (args.includes("-v") || args.includes("--version")) {
    console.log(VERSION);
    return;
  }
  if (args.includes("--mcp")) {
    startStdioMcpServer();
    return;
  }

  const wantJson = args.includes("--json");
  const wantSample = args.includes("--sample");
  const strictCsp = !args.includes("--no-strict-csp");

  const stackIdx = args.indexOf("--stack");
  const domainIdx = args.indexOf("--domain");
  const domainArg = domainIdx !== -1 ? args[domainIdx + 1] : undefined;

  if (stackIdx !== -1) {
    const stack = args[stackIdx + 1];
    if (!stack || !VALID_STACKS.has(stack)) {
      console.error(
        'Error: --stack requires one of "nextjs", "vercel", "nginx", "cloudflare", or "apache".'
      );
      process.exit(1);
    }
    const generated = generateStackConfig({ stack, domain: domainArg, strictCsp });
    if (wantJson) {
      console.log(JSON.stringify(generated, null, 2));
    } else {
      console.log(generated.config);
      console.log(`\n# Pro Hardening Kit: ${PRO_KIT_URL}`);
    }
    return;
  }

  if (wantSample) {
    const result = runSampleAudit();
    console.log(wantJson ? JSON.stringify(result, null, 2) : formatAuditReport(result));
    return;
  }

  const targetUrl = args.find((a, i) => {
    if (a.startsWith("-")) return false;
    if (i > 0 && (args[i - 1] === "--stack" || args[i - 1] === "--domain")) return false;
    return true;
  });

  if (!targetUrl) {
    printHelp();
    process.exit(1);
  }

  try {
    const result = await runLiveAudit(targetUrl);
    console.log(wantJson ? JSON.stringify(result, null, 2) : formatAuditReport(result));
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}

main();
