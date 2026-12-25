import test from "node:test";
import assert from "node:assert/strict";

import {
  BLOCKED_METADATA_HOSTS,
  BLOCKED_SECRET_QUERY_PARAMS,
  decodePathConvergent,
  hasPathTraversal,
  isLoopbackHost,
  extractRawHostname,
  normalizeHostname,
  hasTrailingDotHostname,
  effectivePort,
  parseIpv4Octets,
  parseIpv6Groups,
  extractEmbeddedIpv4,
  extract6to4Ipv4,
  extractTeredoIpv4,
  isIpv6Orchid,
  isPrivateOrReservedIpv4,
  checkBlockedHost,
  isLoopbackAlias,
  isExternalLoopbackOrLocalHost,
  isSameOriginTarget,
} from "../public/url_ssrf.js";

import { validateExternalNotebookUrl } from "../public/export_import.js";

test("IPv4 parsing and private, loopback, CGNAT, metadata, and reserved range blocking", () => {
  assert.deepEqual(parseIpv4Octets("93.184.216.34"), [93, 184, 216, 34]);
  assert.equal(parseIpv4Octets("256.0.0.1"), null);
  assert.equal(parseIpv4Octets("127.1"), null);
  assert.equal(parseIpv4Octets("example.com"), null);

  const blockedIpv4 = [
    "0.0.0.0",
    "0.1.2.3",
    "10.0.0.1",
    "10.255.255.254",
    "100.64.0.1",
    "100.127.255.254",
    "127.0.0.1",
    "127.1.2.3",
    "169.254.169.254",
    "169.254.0.1",
    "172.16.0.1",
    "172.31.255.254",
    "192.168.0.1",
    "192.168.1.42",
    "198.18.0.1",
    "198.19.255.254",
    "224.0.0.1",
    "240.0.0.1",
    "255.255.255.255",
  ];
  for (const ip of blockedIpv4) {
    const octets = parseIpv4Octets(ip);
    assert.ok(octets, `Expected valid IPv4 octets for ${ip}`);
    assert.equal(isPrivateOrReservedIpv4(...octets), true, `Expected private/reserved IPv4 ${ip}`);
    assert.equal(isExternalLoopbackOrLocalHost(ip), true, `Expected external SSRF guard to block ${ip}`);
  }

  // checkBlockedHost specifically blocks unspecified 0/8 and link-local/metadata 169.254/16
  assert.notEqual(checkBlockedHost("0.0.0.0"), null);
  assert.notEqual(checkBlockedHost("169.254.169.254"), null);

  const publicIpv4 = [
    "1.1.1.1",
    "8.8.8.8",
    "93.184.216.34",
    "100.63.255.255",
    "100.128.0.1",
    "172.15.255.255",
    "172.32.0.1",
  ];
  for (const ip of publicIpv4) {
    const octets = parseIpv4Octets(ip);
    assert.equal(isPrivateOrReservedIpv4(...octets), false, `Expected public IPv4 ${ip}`);
    assert.equal(checkBlockedHost(ip), null, `Expected checkBlockedHost to allow ${ip}`);
    assert.equal(isExternalLoopbackOrLocalHost(ip), false, `Expected external SSRF guard to allow ${ip}`);
  }
});

test("IPv6 loopback, link-local, ULA, metadata, NAT64, 6to4, Teredo, ORCHID, embedded IPv4, and zone IDs", () => {
  // Public IPv6 is allowed
  assert.equal(checkBlockedHost("[2606:4700:4700::1111]"), null);
  assert.equal(checkBlockedHost("2001:4860:4860::8888"), null);
  assert.equal(isExternalLoopbackOrLocalHost("[2606:4700:4700::1111]"), false);

  // Zone IDs must fail closed
  assert.equal(parseIpv6Groups("fe80::1%eth0"), null);
  assert.equal(parseIpv6Groups("2606:4700::1%eth0"), null);
  assert.equal(parseIpv6Groups("2606:4700::1%25eth0"), null);
  assert.notEqual(checkBlockedHost("[fe80::1%eth0]"), null);
  assert.notEqual(checkBlockedHost("[fe80::1%25eth0]"), null);
  assert.notEqual(checkBlockedHost("[2606:4700::1%eth0]"), null);
  assert.equal(isExternalLoopbackOrLocalHost("[2606:4700::1%eth0]"), true);

  // Embedded IPv4 helpers take parsed 8-group IPv6 arrays
  assert.deepEqual(extractEmbeddedIpv4(parseIpv6Groups("::ffff:127.0.0.1")), [127, 0, 0, 1]);
  assert.deepEqual(extractEmbeddedIpv4(parseIpv6Groups("::ffff:7f00:1")), [127, 0, 0, 1]);
  assert.deepEqual(extractEmbeddedIpv4(parseIpv6Groups("::127.0.0.1")), [127, 0, 0, 1]);
  assert.deepEqual(extractEmbeddedIpv4(parseIpv6Groups("::ffff:0:a9fe:a9fe")), [169, 254, 169, 254]);
  assert.deepEqual(extractEmbeddedIpv4(parseIpv6Groups("64:ff9b::169.254.169.254")), [169, 254, 169, 254]);

  // 6to4, Teredo, ORCHID helpers
  assert.deepEqual(extract6to4Ipv4(parseIpv6Groups("2002:7f00:0001::1")), [127, 0, 0, 1]);
  assert.deepEqual(extract6to4Ipv4(parseIpv6Groups("2002:a9fe:a9fe::1")), [169, 254, 169, 254]);
  assert.deepEqual(extractTeredoIpv4(parseIpv6Groups("2001:0000:4136:e378:8000:63bf:3fff:fdd2")), [192, 0, 2, 45]);
  assert.equal(isIpv6Orchid(parseIpv6Groups("2001:10::1")), true);
  assert.equal(isIpv6Orchid(parseIpv6Groups("2001:20::1")), true);
  assert.equal(isIpv6Orchid(parseIpv6Groups("2001:4860:4860::8888")), false);

  const blockedExternalIpv6 = [
    "[::]",
    "[::1]",
    "[0:0:0:0:0:0:0:1]",
    "[fe80::1]",
    "[febf::ffff]",
    "[fec0::1]",
    "[fc00::1]",
    "[fd00:ec2::254]",
    "[fd12:3456:789a::1]",
    "[ff02::1]",
    "[64:ff9b::169.254.169.254]",
    "[64:ff9b::10.0.0.1]",
    "[64:ff9b::93.184.216.34]",
    "[64:ff9b:1::1]",
    "[64:ff9b:1::127.0.0.1]",
    "[2002:7f00:0001::1]",
    "[2002:a9fe:a9fe::1]",
    "[2002:0a00:0001::1]",
    "[2001:0000:4136:e378::1]",
    "[2001:10::1]",
    "[2001:20::1]",
    "[::ffff:127.0.0.1]",
    "[::ffff:169.254.169.254]",
    "[::ffff:10.0.0.1]",
    "[::ffff:192.168.1.1]",
    "[::127.0.0.1]",
    "[::ffff:0:169.254.169.254]",
    "[2001:db8::bad::1]",
  ];
  for (const host of blockedExternalIpv6) {
    assert.equal(isExternalLoopbackOrLocalHost(host), true, `Expected external SSRF guard to block ${host}`);
  }

  // checkBlockedHost specifically blocks metadata, NAT64 local-use, Teredo, ORCHID, link/site-local, embedded metadata/loopback, and malformed IPv6
  for (const host of [
    "[::]",
    "[fe80::1]",
    "[fec0::1]",
    "[fd00:ec2::254]",
    "[64:ff9b::169.254.169.254]",
    "[64:ff9b:1::1]",
    "[2002:7f00:0001::1]",
    "[2002:a9fe:a9fe::1]",
    "[2001:0000:4136:e378::1]",
    "[2001:10::1]",
    "[2001:20::1]",
    "[::ffff:127.0.0.1]",
    "[::ffff:169.254.169.254]",
    "[::127.0.0.1]",
    "[::ffff:0:169.254.169.254]",
    "[2001:db8::bad::1]",
  ]) {
    assert.notEqual(checkBlockedHost(host), null, `Expected checkBlockedHost to block ${host}`);
  }
});

test("metadata hostnames, local/internal domains, trailing dots, and loopback aliases", () => {
  assert.ok(BLOCKED_METADATA_HOSTS.includes("metadata.google.internal"));
  assert.ok(BLOCKED_SECRET_QUERY_PARAMS.has("key"));

  const blockedMetadataAndTrailing = [
    "metadata.google.internal",
    "sub.metadata.google.internal",
    "metadata.goog",
    "instance-data",
    "metadata.azure.internal",
    "example.com.",
    "localhost.",
    "metadata.google.internal.",
  ];
  for (const host of blockedMetadataAndTrailing) {
    assert.notEqual(checkBlockedHost(host), null, `Expected checkBlockedHost to block ${host}`);
    assert.equal(isExternalLoopbackOrLocalHost(host), true, `Expected external SSRF guard to block ${host}`);
  }

  for (const localName of ["localhost", "sub.localhost", "printer.local", "service.internal"]) {
    assert.equal(isExternalLoopbackOrLocalHost(localName), true, `Expected external SSRF guard to block ${localName}`);
  }

  assert.equal(hasTrailingDotHostname("example.com."), true);
  assert.equal(hasTrailingDotHostname("example.com"), false);
  assert.equal(extractRawHostname("https://example.com./foo.livemd"), "example.com.");
  assert.equal(extractRawHostname("https://[fe80::1%25eth0]/foo"), "[fe80::1%25eth0]");
  assert.equal(normalizeHostname("Example.COM."), "example.com");

  assert.equal(isLoopbackHost("localhost"), true);
  assert.equal(isLoopbackHost("127.0.0.1"), true);
  assert.equal(isLoopbackHost("::1"), true);
  assert.equal(isLoopbackHost("[::1]"), true);
  assert.equal(isLoopbackHost("localhost."), false);
  assert.equal(isLoopbackHost("example.com"), false);
  assert.equal(isLoopbackHost("127.0.0.1.evil.com"), false);

  assert.equal(isLoopbackAlias("localhost"), true);
  assert.equal(isLoopbackAlias("sub.localhost"), true);
  assert.equal(isLoopbackAlias("127.0.0.1"), true);
  assert.equal(isLoopbackAlias("127.255.0.1"), true);
  assert.equal(isLoopbackAlias("[::1]"), true);
  assert.equal(isLoopbackAlias("::ffff:127.0.0.1"), true);
  assert.equal(isExternalLoopbackOrLocalHost("api.openai.com"), false);
});

test("same-origin detection, effectivePort, and convergent path traversal rejection", () => {
  assert.equal(effectivePort(new URL("https://livemd.page/a")), "443");
  assert.equal(effectivePort(new URL("http://localhost/a")), "80");
  assert.equal(effectivePort(new URL("http://localhost:8080/a")), "8080");

  assert.equal(isSameOriginTarget(new URL("https://livemd.page/foo"), "https://livemd.page"), true);
  assert.equal(isSameOriginTarget(new URL("https://livemd.page./foo"), "https://livemd.page"), true);
  assert.equal(isSameOriginTarget(new URL("https://other.page/foo"), "https://livemd.page"), false);
  assert.equal(isSameOriginTarget(new URL("http://127.0.0.1:4173/x"), "http://localhost:4173"), true);
  assert.equal(isSameOriginTarget(new URL("http://[::1]:4173/x"), "http://localhost:4173"), true);
  assert.equal(isSameOriginTarget(new URL("http://127.0.0.1:11434/v1"), "http://localhost:4173"), false);

  assert.equal(decodePathConvergent("/v1/responses", (s) => s.includes("..")), false);
  assert.equal(decodePathConvergent("/v1/%ZZ", (s) => s.includes("..")), true);
  assert.equal(decodePathConvergent("/v1/%252525252e%252525252e/x", (s) => s.includes("..")), true);

  const badPaths = [
    "/../secret",
    "/v1/%2e%2e/admin",
    "/v1/%252e%252e/admin",
    "/v1/%2e/test",
    "/v1/foo\\bar",
    "/v1/foo%5cbar",
    "/v1/foo\0bar",
    "/v1/foo%00bar",
    "/v1/%ZZbad",
  ];
  for (const p of badPaths) {
    assert.equal(hasPathTraversal(p), true, `Expected traversal rejection for ${p}`);
  }
  assert.equal(hasPathTraversal("/v1/responses"), false);
  assert.equal(hasPathTraversal("/owner/repo/main/demo.livemd"), false);
});

test("validateExternalNotebookUrl enforces url_ssrf across IPv4/IPv6, metadata, NAT64, zone IDs, trailing dots, and same-origin", () => {
  const ok = validateExternalNotebookUrl("https://raw.githubusercontent.com/livebook-dev/livebook/main/README.md", {
    selfOrigin: "https://livemd.page",
  });
  assert.equal(ok.fetchUrl, "https://raw.githubusercontent.com/livebook-dev/livebook/main/README.md");
  assert.equal(ok.displayHost, "raw.githubusercontent.com");

  const rejectedUrls = [
    "http://raw.githubusercontent.com/user/repo/main/demo.livemd",
    "https://user:pass@raw.githubusercontent.com/user/repo/main/demo.livemd",
    "https://127.0.0.1/demo.livemd",
    "https://012.0.0.1/demo.livemd",
    "https://localhost/demo.livemd",
    "https://10.0.0.5/demo.livemd",
    "https://100.64.0.1/demo.livemd",
    "https://169.254.169.254/latest/meta-data/",
    "https://metadata.google.internal/computeMetadata/v1/",
    "https://[fd00:ec2::254]/latest/meta-data/",
    "https://[fe80::1]/demo.livemd",
    "https://[fe80::1%25eth0]/demo.livemd",
    "https://[64:ff9b::169.254.169.254]/demo.livemd",
    "https://[64:ff9b:1::1]/demo.livemd",
    "https://[2002:7f00:0001::1]/demo.livemd",
    "https://[2001:0000:4136:e378::1]/demo.livemd",
    "https://[2001:10::1]/demo.livemd",
    "https://[::ffff:127.0.0.1]/demo.livemd",
    "https://service.local/demo.livemd",
    "https://internal.internal/demo.livemd",
    "https://raw.githubusercontent.com./user/repo/main/demo.livemd",
    "https://livemd.page/demo.livemd",
    "https://raw.githubusercontent.com/user/repo/%2e%2e/secret.livemd",
  ];

  for (const url of rejectedUrls) {
    assert.throws(
      () => validateExternalNotebookUrl(url, { selfOrigin: "https://livemd.page" }),
      `Expected validateExternalNotebookUrl to reject ${url}`
    );
  }
});
