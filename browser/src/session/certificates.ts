import { X509Certificate } from "node:crypto";
import fs from "node:fs";

import type { Certificate, Session } from "electron";

const ACCEPT = 0;
const USE_CHROMIUM_RESULT = -3;
const ERR_CERT_AUTHORITY_INVALID = -202;
const SERVER_AUTHENTICATION = "1.3.6.1.5.5.7.3.1";

export function readAuthorities(files: Map<string, string>): {
  trusted: Map<string, X509Certificate>;
  failures: string[];
} {
  const trusted = new Map<string, X509Certificate>();
  const failures: string[] = [];
  for (const [host, file] of files) {
    try {
      trusted.set(host, new X509Certificate(fs.readFileSync(file)));
    } catch (error) {
      failures.push(`${file}: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
  return { trusted, failures };
}

export function trustAuthorities(target: Session, trusted: Map<string, X509Certificate>): void {
  if (trusted.size === 0) return target.setCertificateVerifyProc(null);
  target.setCertificateVerifyProc(({ hostname, certificate, errorCode }, callback) => {
    const authority = trusted.get(hostname);
    const accepted =
      authority !== undefined &&
      errorCode === ERR_CERT_AUTHORITY_INVALID &&
      issuedFor(hostname, pemChain(certificate), authority, new Date());
    callback(accepted ? ACCEPT : USE_CHROMIUM_RESULT);
  });
}

function pemChain(certificate: Certificate): string[] {
  const chain: string[] = [];
  for (let next: Certificate | undefined = certificate; next && !chain.includes(next.data); next = next.issuerCert) {
    chain.push(next.data);
  }
  return chain;
}

// Chromium reports an unknown authority ahead of a wrong host name or an expired date, so those are checked here too.
export function issuedFor(hostname: string, chain: string[], authority: X509Certificate, now: Date): boolean {
  try {
    const [site, ...issuers] = chain.map((pem) => new X509Certificate(pem));
    if (!site.checkHost(hostname) || !isCurrent(authority, now)) return false;
    if (site.keyUsage && !site.keyUsage.includes(SERVER_AUTHENTICATION)) return false;
    let current = site;
    for (const issuer of issuers) {
      if (!isCurrent(current, now)) return false;
      if (isSignedBy(current, authority)) return true;
      if (!isSignedBy(current, issuer)) return false;
      current = issuer;
    }
    return isCurrent(current, now) && isSignedBy(current, authority);
  } catch {
    return false;
  }
}

function isSignedBy(certificate: X509Certificate, issuer: X509Certificate): boolean {
  return issuer.ca && certificate.checkIssued(issuer) && certificate.verify(issuer.publicKey);
}

function isCurrent(certificate: X509Certificate, now: Date): boolean {
  return new Date(certificate.validFrom) <= now && now <= new Date(certificate.validTo);
}
