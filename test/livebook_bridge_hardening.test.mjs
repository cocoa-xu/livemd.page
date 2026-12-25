import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";

import {
  CookieJar,
  MAX_CONCURRENT_GUEST_HTTP,
  MAX_CONCURRENT_GUEST_LONGPOLL,
  MAX_COOKIE_JAR_CHARS,
  MAX_GUEST_HTTP_HEADERS,
  MAX_WS_PENDING_WRITE_BYTES,
  guestHttpRequest,
  openGuestWebSocket,
} from "../public/bridge/livebook_bridge.js";

function createStrictHttpVm({ delayMs = 0, onRequest = null } = {}) {
  const events = [];
  return {
    events,
    async connect(port) {
      let reqRaw = "";
      let writerClosedEarly = false;
      let responseSent = false;
      let sockClosed = false;
      let cancelDelay = null;
      const sockRecord = { port, closed: false, writerClosedBeforeResponse: false };
      events.push(sockRecord);

      return {
        writable: {
          getWriter() {
            return {
              async write(chunk) {
                reqRaw += new TextDecoder().decode(chunk);
              },
              async close() {
                if (!responseSent) {
                  writerClosedEarly = true;
                  sockRecord.writerClosedBeforeResponse = true;
                }
              },
              releaseLock() {},
            };
          },
        },
        readable: {
          getReader() {
            return {
              async read() {
                if (responseSent || sockClosed) return { value: undefined, done: true };
                if (delayMs > 0) {
                  await new Promise((resolve) => {
                    const t = setTimeout(resolve, delayMs);
                    cancelDelay = () => {
                      clearTimeout(t);
                      resolve();
                    };
                  });
                }
                if (sockClosed) throw new Error("Socket closed");
                responseSent = true;
                onRequest?.(reqRaw);
                if (writerClosedEarly) {
                  // Strict HTTP/1.1 server rejects premature client half-close
                  return {
                    value: new TextEncoder().encode(
                      "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 10\r\n\r\nhalf-close"
                    ),
                    done: false,
                  };
                }
                return {
                  value: new TextEncoder().encode(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok"
                  ),
                  done: false,
                };
              },
              async cancel() {
                sockClosed = true;
                sockRecord.closed = true;
                cancelDelay?.();
              },
              releaseLock() {},
            };
          },
        },
        close() {
          sockClosed = true;
          sockRecord.closed = true;
          cancelDelay?.();
        },
      };
    },
  };
}

test("guestHttpRequest avoids premature writer.close(), defaults Accept-Encoding to gzip, identity for Plug.Static, and exports 8/16 concurrency limits", async () => {
  assert.equal(MAX_CONCURRENT_GUEST_HTTP, 8);
  assert.equal(MAX_CONCURRENT_GUEST_LONGPOLL, 16);

  let capturedRaw = "";
  const vm = createStrictHttpVm({
    onRequest: (raw) => {
      capturedRaw = raw;
    },
  });

  const res = await guestHttpRequest(
    vm,
    8080,
    {
      method: "GET",
      path: "/sessions/test",
      headers: [
        ["Upgrade", "websocket"],
        ["Expect", "100-continue"],
        ["TE", "trailers"],
        ["Trailer", "X-Digest"],
        ["Proxy-Authorization", "Basic secret"],
        ["Proxy-Connection", "keep-alive"],
        ["X-Custom", "yes"],
      ],
    },
    null,
    "127.0.0.1:8080"
  );

  assert.equal(res.status, 200);
  assert.equal(new TextDecoder().decode(res.body), "ok");
  assert.equal(vm.events[0].writerClosedBeforeResponse, false);

  const lowerReq = capturedRaw.toLowerCase();
  assert.ok(lowerReq.includes("accept-encoding: gzip, identity\r\n"));
  assert.ok(lowerReq.includes("x-custom: yes\r\n"));
  for (const forbidden of [
    "upgrade:",
    "expect:",
    "te:",
    "trailer:",
    "proxy-authorization:",
    "proxy-connection:",
  ]) {
    assert.equal(lowerReq.includes(forbidden), false, `Expected ${forbidden} to be stripped`);
  }
});

test("guestHttpRequest enforces MAX_GUEST_HTTP_HEADERS (128) and aborts immediately on AbortSignal without retrying", async () => {
  const vm = createStrictHttpVm({ delayMs: 250 });

  // > 128 headers rejected before opening a VM socket
  const tooMany = Array.from({ length: MAX_GUEST_HTTP_HEADERS + 1 }, (_, i) => [`X-H-${i}`, "v"]);
  await assert.rejects(
    () => guestHttpRequest(vm, 8080, { method: "GET", path: "/", headers: tooMany }, null),
    /Too many HTTP request headers/
  );
  assert.equal(vm.events.length, 0);

  // Pre-aborted signal rejects immediately without touching VM
  const acPre = new AbortController();
  acPre.abort(new Error("peer gone"));
  await assert.rejects(
    () => guestHttpRequest(vm, 8080, { method: "GET", path: "/" }, null, "127.0.0.1:8080", { signal: acPre.signal }),
    /aborted/i
  );
  assert.equal(vm.events.length, 0);

  // In-flight abort closes VM socket immediately without retrying
  const acMid = new AbortController();
  const startedAt = Date.now();
  const p = guestHttpRequest(vm, 8080, { method: "GET", path: "/slow" }, null, "127.0.0.1:8080", {
    signal: acMid.signal,
    timeoutMs: 5000,
  });
  setTimeout(() => acMid.abort(new Error("disconnected")), 25);
  await assert.rejects(() => p, /aborted/i);
  const elapsed = Date.now() - startedAt;
  assert.ok(elapsed < 180, `Expected prompt abort, took ${elapsed}ms`);
  assert.equal(vm.events.length, 1, "Aborted request must not retry");
  assert.equal(vm.events[0].closed, true);
});

test("CookieJar enforces 32 KiB total size cap via LRU eviction and supports clear()", () => {
  assert.equal(MAX_COOKIE_JAR_CHARS, 32768);
  const jar = new CookieJar();

  // Add 12 cookies of ~3500 chars each (~42 KiB total) -> oldest must be evicted to stay <= 32768
  const val = "v".repeat(3500);
  for (let i = 0; i < 12; i++) {
    jar.ingestSetCookie(`c${i}=${val}; Path=/`);
  }

  const header = jar.headerValue();
  assert.ok(header.length <= MAX_COOKIE_JAR_CHARS, `Header length ${header.length} exceeded cap`);
  assert.equal(header.includes("c0="), false, "Oldest cookie should be evicted");
  assert.equal(header.includes("c11="), true, "Newest cookie should be retained");

  jar.clear();
  assert.equal(jar.headerValue(), "");
});

test("openGuestWebSocket serializes writes via writeChain and closes with 1009 when pending write bytes exceed cap", async () => {
  assert.equal(MAX_WS_PENDING_WRITE_BYTES, 8 * 1024 * 1024);

  let releaseFirstWrite = null;
  let writeActive = 0;
  let maxConcurrentWrites = 0;
  let writeCount = 0;

  const mockVm = {
    async connect() {
      let handshakeDone = false;
      let wsKey = "";
      let closed = false;
      let holdRead = null;
      return {
        writable: {
          getWriter() {
            return {
              async write(chunk) {
                if (!handshakeDone) {
                  const text = new TextDecoder().decode(chunk);
                  const m = text.match(/Sec-WebSocket-Key:\s*([^\r\n]+)/i);
                  if (m) wsKey = m[1].trim();
                  return;
                }
                writeCount++;
                writeActive++;
                maxConcurrentWrites = Math.max(maxConcurrentWrites, writeActive);
                if (writeCount === 1) {
                  await new Promise((r) => {
                    releaseFirstWrite = r;
                  });
                }
                writeActive--;
              },
              releaseLock() {},
            };
          },
        },
        readable: {
          getReader() {
            return {
              async read() {
                if (!handshakeDone) {
                  handshakeDone = true;
                  const accept = crypto
                    .createHash("sha1")
                    .update(wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
                    .digest("base64");
                  return {
                    value: new TextEncoder().encode(
                      "HTTP/1.1 101 Switching Protocols\r\n" +
                        "Upgrade: websocket\r\n" +
                        "Connection: Upgrade\r\n" +
                        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
                    ),
                    done: false,
                  };
                }
                if (closed) return { value: undefined, done: true };
                await new Promise((r) => {
                  holdRead = r;
                });
                return { value: undefined, done: true };
              },
              async cancel() {
                closed = true;
                holdRead?.();
              },
              releaseLock() {},
            };
          },
        },
        close() {
          closed = true;
          holdRead?.();
        },
      };
    },
  };

  const portMsgs = [];
  const clientPort = {
    onmessage: null,
    start() {},
    postMessage(msg) {
      portMsgs.push(msg);
    },
    close() {},
  };

  const wsPromise = openGuestWebSocket(
    mockVm,
    8080,
    "/live/websocket?vsn=2.0.0",
    [],
    "http://127.0.0.1:8080",
    null,
    clientPort,
    "127.0.0.1:8080",
    { maxPendingWriteBytes: 2048 }
  );

  await new Promise((r) => setTimeout(r, 20));
  assert.ok(portMsgs.some((m) => m.type === "open"));

  // Send two small frames while first write is stalled -> must serialize strictly (maxConcurrentWrites === 1)
  clientPort.onmessage({ data: { type: "send", data: "a".repeat(600) } });
  clientPort.onmessage({ data: { type: "send", data: "b".repeat(600) } });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(maxConcurrentWrites, 1);

  // Third frame pushes pendingWriteBytes > 2048 -> immediate 1009 close
  clientPort.onmessage({ data: { type: "send", data: "c".repeat(1200) } });
  releaseFirstWrite?.();
  await wsPromise;

  assert.ok(
    portMsgs.some((m) => m.type === "close" && m.code === 1009),
    "Expected close 1009 when pending write queue exceeds maxPendingWriteBytes"
  );
});
