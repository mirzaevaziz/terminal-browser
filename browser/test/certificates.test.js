const test = require("node:test");
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const { X509Certificate } = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const { issuedFor } = require("../dist/session/certificates");

const HOST = "site.example";
const dir = fs.mkdtempSync(path.join(os.tmpdir(), "certificates-"));
test.after(() => fs.rmSync(dir, { recursive: true, force: true }));

const openssl = (...args) => execFileSync("openssl", args, { cwd: dir, stdio: ["ignore", "pipe", "ignore"] });
const read = (name) => fs.readFileSync(path.join(dir, `${name}.pem`), "utf8");

function issue(name, subject, issuer, extensions) {
  openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", `/CN=${subject}`, "-keyout", `${name}.key`, "-out", `${name}.csr`);
  fs.writeFileSync(path.join(dir, `${name}.ext`), extensions);
  const signer = issuer ? ["-CA", `${issuer}.pem`, "-CAkey", `${issuer}.key`, "-CAcreateserial"] : ["-signkey", `${name}.key`];
  openssl("x509", "-req", "-in", `${name}.csr`, ...signer, "-days", "30", "-extfile", `${name}.ext`, "-out", `${name}.pem`);
  return read(name);
}

const CA = "basicConstraints=critical,CA:TRUE\n";
const SITE = `basicConstraints=CA:FALSE\nsubjectAltName=DNS:${HOST}\nextendedKeyUsage=serverAuth\n`;

const root = issue("root", "Root", null, CA);
const middle = issue("middle", "Middle", "root", CA);
const site = issue("site", HOST, "middle", SITE);
const authority = new X509Certificate(root);

test("accepts a site whose chain leads to the authority, with or without the authority in it", () => {
  assert.equal(issuedFor(HOST, [site, middle, root], authority, new Date()), true);
  assert.equal(issuedFor(HOST, [site, middle], authority, new Date()), true);
});

test("refuses another host name, an expired chain and a missing link", () => {
  assert.equal(issuedFor("other.example", [site, middle, root], authority, new Date()), false);
  assert.equal(issuedFor(HOST, [site, middle, root], authority, new Date(Date.now() + 60 * 86_400_000)), false);
  assert.equal(issuedFor(HOST, [site, root], authority, new Date()), false);
  assert.equal(issuedFor(HOST, [], authority, new Date()), false);
});

test("refuses a forged chain that only carries the real authority along", () => {
  issue("fakeroot", "Root", null, CA);
  const forged = issue("forged", HOST, "fakeroot", SITE);
  assert.equal(issuedFor(HOST, [forged, root], authority, new Date()), false);
  assert.equal(issuedFor(HOST, [forged, read("fakeroot")], authority, new Date()), false);
});

test("refuses a site certificate used as an issuer and one not meant for servers", () => {
  const child = issue("child", HOST, "site", SITE);
  assert.equal(issuedFor(HOST, [child, site, middle, root], authority, new Date()), false);
  const client = issue("client", HOST, "middle", SITE.replace("serverAuth", "clientAuth"));
  assert.equal(issuedFor(HOST, [client, middle, root], authority, new Date()), false);
});
