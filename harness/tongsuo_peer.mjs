#!/usr/bin/env node
/**
 * Real-TCP Node.js peer driver for MoonTLCP <-> Tongsuo (enable-ntls) TLCP 1.1
 * bidirectional interoperability testing.
 *
 * Modes:
 *   --mode client   Connect to external TLCP server (e.g. `tongsuo s_server -enable_ntls`)
 *   --mode server   Listen on TCP for external TLCP client (e.g. `tongsuo s_client -enable_ntls -ntls`)
 *   --mode self-test  Run pure MoonTLCP client <-> MoonTLCP server real-TCP loopback
 *                     covering ECC/ECDHE suites, mTLCP mutual auth, long connections,
 *                     and concurrent multi-connection stress.
 */

import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');
const BRIDGE_PATH = path.join(
  ROOT,
  '_build',
  'js',
  'release',
  'build',
  'harness',
  'tongsuo_bridge',
  'tongsuo_bridge.js',
);

const bridge = await import(pathToFileURL(BRIDGE_PATH).href);

function parseArgs(argv) {
  const out = {};
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const k = a.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        out[k] = true;
      } else {
        out[k] = next;
        i++;
      }
    }
  }
  return out;
}

function mustOk(raw, ctx) {
  const res = JSON.parse(raw);
  if (!res.ok) {
    throw new Error(`${ctx} failed: ${res.error || raw}`);
  }
  return res;
}

function flushOut(handle, socket) {
  const out = mustOk(bridge.bridge_poll_out(handle), 'poll_out');
  if (out.bytes > 0) {
    socket.write(Buffer.from(out.hex, 'hex'));
  }
  return out;
}

function uniqueSeed(base, index) {
  return base + index.toString(16).padStart(4, '0');
}

function buildMessages(count, prefix, single) {
  if (count === 1) {
    return [single || `${prefix}\n`];
  }
  const out = [];
  for (let i = 0; i < count; i++) {
    out.push(`${prefix}-${i}\n`);
  }
  return out;
}

function buildExpectations(count, prefix, single) {
  if (count === 1) {
    if (!single) {
      throw new Error(
        'missing expected message: pass --expect (or --expect-count/--expect-prefix)',
      );
    }
    return [single];
  }
  const out = [];
  for (let i = 0; i < count; i++) {
    out.push(`${prefix}-${i}\n`);
  }
  return out;
}

function allPresent(text, tokens) {
  if (!tokens || tokens.length === 0) {
    throw new Error('expected message token list must not be empty');
  }
  const lines = text.split(/\r?\n/);
  return tokens.every((t) => {
    const needle = t.replace(/\r?\n$/, '');
    if (needle.length === 0) return false;
    if (needle.includes('\n')) {
      const escaped = needle.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      return new RegExp(`(?:^|\\n)${escaped}(?:\\n|$)`).test(text);
    }
    return lines.includes(needle);
  });
}

function createClientHandle(args, caDerHex, suite, seedHex) {
  const certKeys = [
    'client-sign-der',
    'client-sign-priv-hex',
    'client-enc-der',
    'client-enc-priv-hex',
  ];
  const hasCerts = certKeys.every((k) => args[k]);
  if (hasCerts) {
    return mustOk(
      bridge.bridge_new_client_mtls(
        caDerHex,
        suite,
        seedHex,
        fs.readFileSync(args['client-sign-der']).toString('hex'),
        args['client-sign-priv-hex'],
        fs.readFileSync(args['client-enc-der']).toString('hex'),
        args['client-enc-priv-hex'],
      ),
      'new_client_mtls',
    );
  }
  return mustOk(bridge.bridge_new_client(caDerHex, suite, seedHex), 'new_client');
}

function createServerHandle(args, suite, seedHex) {
  const signDerHex = fs.readFileSync(args['sign-der']).toString('hex');
  const encDerHex = fs.readFileSync(args['enc-der']).toString('hex');
  const requireClientCert =
    args['require-client-cert'] === true ||
    args['require-client-cert'] === 'true' ||
    Boolean(args['client-ca-der']);
  if (requireClientCert) {
    if (!args['client-ca-der']) {
      throw new Error('--require-client-cert requires --client-ca-der');
    }
    const clientCaDerHex = fs
      .readFileSync(args['client-ca-der'])
      .toString('hex');
    return mustOk(
      bridge.bridge_new_server_mtls(
        signDerHex,
        args['sign-priv-hex'],
        encDerHex,
        args['enc-priv-hex'],
        suite,
        seedHex,
        clientCaDerHex,
      ),
      'new_server_mtls',
    );
  }
  return mustOk(
    bridge.bridge_new_server(
      signDerHex,
      args['sign-priv-hex'],
      encDerHex,
      args['enc-priv-hex'],
      suite,
      seedHex,
    ),
    'new_server',
  );
}

async function runClientConnection(args, index) {
  const caDerHex = fs.readFileSync(args['ca-der']).toString('hex');
  const suite = args.suite;
  const host = args.host || '127.0.0.1';
  const port = Number(args.port);
  const sendCount = Number(args['send-count'] || 1);
  const expectCount = Number(args['expect-count'] || 1);
  const sendPrefix = args['send-prefix'] || 'HELLO-FROM-MOONTCLP-CLIENT';
  const expectPrefix = args['expect-prefix'] || '';
  const seedHex = uniqueSeed(
    args.seed || '11223344556677889900aabbccddeeff',
    index,
  );
  const timeoutMs = Number(args.timeout || 60000);

  const created = createClientHandle(args, caDerHex, suite, seedHex);
  const handle = created.handle;
  const messages = buildMessages(sendCount, sendPrefix, args.send);
  const expected = buildExpectations(expectCount, expectPrefix, args.expect);

  return new Promise((resolve, reject) => {
    let sentApp = false;
    let receivedText = '';
    let negotiatedSuite = '';
    let peerCn = '';
    let settled = false;

    const finish = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      if (err) reject(err);
      else resolve({ suite: negotiatedSuite, received: receivedText, peer_cn: peerCn });
    };

    const timer = setTimeout(() => {
      finish(
        new Error(
          `client timeout after ${timeoutMs}ms (sentApp=${sentApp}, received=${JSON.stringify(receivedText)})`,
        ),
      );
    }, timeoutMs);

    const socket = net.createConnection({ host, port }, () => {
      try {
        flushOut(handle, socket);
      } catch (e) {
        finish(e);
      }
    });

    socket.on('data', (chunk) => {
      try {
        const fed = mustOk(
          bridge.bridge_feed_in(handle, chunk.toString('hex')),
          'client feed_in',
        );
        if (fed.suite) negotiatedSuite = fed.suite;
        if (fed.peer_cn) peerCn = fed.peer_cn;
        if (fed.failed) {
          finish(
            new Error(
              `client handshake failed (suite=${negotiatedSuite}, received=${JSON.stringify(receivedText)})`,
            ),
          );
          return;
        }
        flushOut(handle, socket);

        if (fed.established && !sentApp) {
          sentApp = true;
          for (const msg of messages) {
            mustOk(bridge.bridge_send_app(handle, msg), 'client send_app');
          }
          flushOut(handle, socket);
        }

        if (fed.app_hex && fed.app_hex.length > 0) {
          receivedText += Buffer.from(fed.app_hex, 'hex').toString('utf8');
        }

        if (sentApp && allPresent(receivedText, expected)) {
          try {
            bridge.bridge_close(handle);
            flushOut(handle, socket);
          } catch (_) {
            // ignore close_notify errors if peer closed first
          }
          socket.end();
          finish(null);
        } else if (fed.peer_closed) {
          if (sentApp && allPresent(receivedText, expected)) {
            finish(null);
          } else {
            finish(
              new Error(
                `peer closed early before expected message (received=${JSON.stringify(receivedText)})`,
              ),
            );
          }
        }
      } catch (e) {
        finish(e);
      }
    });

    socket.on('end', () => {
      if (!settled) {
        if (sentApp && allPresent(receivedText, expected)) {
          finish(null);
        } else {
          finish(
            new Error(
              `socket ended before expected message (received=${JSON.stringify(receivedText)})`,
            ),
          );
        }
      }
    });

    socket.on('error', (err) => finish(err));
  });
}

async function runClient(args) {
  const connections = Number(args.connections || 1);
  const settled = await Promise.allSettled(
    Array.from({ length: connections }, (_, i) => runClientConnection(args, i)),
  );
  const failed = settled.find((r) => r.status === 'rejected');
  if (failed) {
    throw failed.reason;
  }
  const results = settled.map((r) => r.value);
  return connections === 1 ? results[0] : { connections, results };
}

async function runServer(args) {
  const suite = args.suite;
  const host = args.host || '127.0.0.1';
  const port = Number(args.port || 0);
  const connections = Number(args.connections || 1);
  const expectCount = Number(args['expect-count'] || 1);
  const replyCount = Number(args['reply-count'] || 1);
  const expectPrefix = args['expect-prefix'] || '';
  const replyPrefix = args['reply-prefix'] || 'HELLO-FROM-MOONTCLP-SERVER';
  const expectPeerCn = args['expect-peer-cn'] || '';
  const seedBase = args.seed || 'ffeeddccbbaa00998877665544332211';
  const timeoutMs = Number(args.timeout || 60000);
  const expected = buildExpectations(expectCount, expectPrefix, args.expect);
  const replies = buildMessages(replyCount, replyPrefix, args.reply);

  return new Promise((resolve, reject) => {
    let nextIndex = 0;
    let completed = 0;
    let settled = false;
    const results = [];

    const finish = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      server.close();
      if (err) reject(err);
      else resolve(connections === 1 ? results[0] : { connections, results });
    };

    const timer = setTimeout(() => {
      finish(
        new Error(
          `server timeout after ${timeoutMs}ms (completed=${completed}/${connections})`,
        ),
      );
    }, timeoutMs);

    const server = net.createServer((socket) => {
      const index = nextIndex++;
      let handle;
      try {
        const created = createServerHandle(
          args,
          suite,
          uniqueSeed(seedBase, index),
        );
        handle = created.handle;
      } catch (e) {
        finish(e);
        return;
      }

      let replied = false;
      let receivedText = '';
      let negotiatedSuite = '';
      let peerCn = '';
      let connDone = false;

      const complete = (err) => {
        if (connDone) return;
        connDone = true;
        if (err) {
          finish(err);
          return;
        }
        results.push({
          suite: negotiatedSuite,
          received: receivedText,
          peer_cn: peerCn,
        });
        completed++;
        if (completed === connections) {
          finish(null);
        }
      };

      socket.on('data', (chunk) => {
        try {
          const fed = mustOk(
            bridge.bridge_feed_in(handle, chunk.toString('hex')),
            'server feed_in',
          );
          if (fed.suite) negotiatedSuite = fed.suite;
          if (fed.peer_cn) peerCn = fed.peer_cn;
          if (fed.failed) {
            complete(
              new Error(
                `server handshake failed (suite=${negotiatedSuite}, received=${JSON.stringify(receivedText)})`,
              ),
            );
            return;
          }
          flushOut(handle, socket);

          if (fed.app_hex && fed.app_hex.length > 0) {
            receivedText += Buffer.from(fed.app_hex, 'hex').toString('utf8');
          }

          if (expectPeerCn && fed.established && peerCn !== expectPeerCn) {
            complete(
              new Error(
                `unexpected client certificate CN: got ${peerCn}, expected ${expectPeerCn}`,
              ),
            );
            return;
          }

          if (
            fed.established &&
            !replied &&
            allPresent(receivedText, expected)
          ) {
            replied = true;
            for (const msg of replies) {
              mustOk(bridge.bridge_send_app(handle, msg), 'server send_app');
            }
            flushOut(handle, socket);
            if (!connDone) {
              try {
                bridge.bridge_close(handle);
                flushOut(handle, socket);
              } catch (_) {
                // ignore if peer already closed
              }
              socket.end();
              complete(null);
            }
          } else if (fed.peer_closed) {
            if (replied) complete(null);
            else {
              complete(
                new Error(
                  `client closed early before expected message (received=${JSON.stringify(receivedText)})`,
                ),
              );
            }
          }
        } catch (e) {
          complete(e);
        }
      });

      socket.on('error', (err) => {
        if (!replied) complete(err);
      });

      socket.on('end', () => {
        if (!connDone && replied) complete(null);
      });
    });

    server.on('error', (err) => finish(err));

    server.listen(port, host, () => {
      const actualPort = server.address().port;
      process.stdout.write(`LISTENING ${actualPort}\n`);
    });
  });
}

function runLoopbackConnection({ pki, suite, mtls, messages, replies, index }) {
  const seedC = uniqueSeed('0102030405060708', index);
  const seedS = uniqueSeed('0807060504030201', index);
  let serverH;
  let clientH;
  if (mtls) {
    serverH = mustOk(
      bridge.bridge_new_server_mtls(
        pki.sign_der_hex,
        pki.sign_priv_hex,
        pki.enc_der_hex,
        pki.enc_priv_hex,
        suite,
        seedS,
        pki.ca_der_hex,
      ),
      'loopback server mtls',
    ).handle;
    clientH = mustOk(
      bridge.bridge_new_client_mtls(
        pki.ca_der_hex,
        suite,
        seedC,
        pki.client_sign_der_hex,
        pki.client_sign_priv_hex,
        pki.client_enc_der_hex,
        pki.client_enc_priv_hex,
      ),
      'loopback client mtls',
    ).handle;
  } else {
    serverH = mustOk(
      bridge.bridge_new_server(
        pki.sign_der_hex,
        pki.sign_priv_hex,
        pki.enc_der_hex,
        pki.enc_priv_hex,
        suite,
        seedS,
      ),
      'loopback server',
    ).handle;
    clientH = mustOk(
      bridge.bridge_new_client(pki.ca_der_hex, suite, seedC),
      'loopback client',
    ).handle;
  }

  return new Promise((resolve, reject) => {
    let sRecv = '';
    let cRecv = '';
    let cPeerCn = '';
    let sPeerCn = '';
    let cSuite = '';
    let sSuite = '';
    let cSent = false;
    let sSent = false;
    let settled = false;
    const expectedC = replies;
    const expectedS = messages;

    const finish = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      srv.close();
      if (err) reject(err);
      else {
        resolve({
          suite,
          client_suite: cSuite,
          server_suite: sSuite,
          mtls,
          messages: messages.length,
          client_got: cRecv.trim(),
          server_got: sRecv.trim(),
          client_peer_cn: cPeerCn,
          server_peer_cn: sPeerCn,
        });
      }
    };

    const timer = setTimeout(
      () => finish(new Error(`loopback timeout for ${suite} (mtls=${mtls}, index=${index})`)),
      60000,
    );

    const srv = net.createServer((sSock) => {
      sSock.on('data', (chunk) => {
        try {
          const fed = mustOk(
            bridge.bridge_feed_in(serverH, chunk.toString('hex')),
            'loopback s feed',
          );
          if (fed.suite) sSuite = fed.suite;
          if (fed.peer_cn) sPeerCn = fed.peer_cn;
          if (fed.failed) {
            finish(new Error(`loopback server handshake failed for ${suite}`));
            return;
          }
          flushOut(serverH, sSock);
          if (fed.app_hex) {
            sRecv += Buffer.from(fed.app_hex, 'hex').toString('utf8');
          }
          if (fed.established && !sSent && allPresent(sRecv, expectedS)) {
            sSent = true;
            for (const msg of replies) {
              mustOk(bridge.bridge_send_app(serverH, msg), 'loopback s send');
            }
            flushOut(serverH, sSock);
          }
        } catch (e) {
          finish(e);
        }
      });
      sSock.on('error', (e) => finish(e));
    });

    srv.on('error', (e) => finish(e));

    srv.listen(0, '127.0.0.1', () => {
      const port = srv.address().port;
      const cSock = net.createConnection({ host: '127.0.0.1', port }, () => {
        try {
          flushOut(clientH, cSock);
        } catch (e) {
          finish(e);
        }
      });
      cSock.on('data', (chunk) => {
        try {
          const fed = mustOk(
            bridge.bridge_feed_in(clientH, chunk.toString('hex')),
            'loopback c feed',
          );
          if (fed.suite) cSuite = fed.suite;
          if (fed.peer_cn) cPeerCn = fed.peer_cn;
          if (fed.failed) {
            finish(new Error(`loopback client handshake failed for ${suite}`));
            return;
          }
          flushOut(clientH, cSock);
          if (fed.established && !cSent) {
            cSent = true;
            for (const msg of messages) {
              mustOk(bridge.bridge_send_app(clientH, msg), 'loopback c send');
            }
            flushOut(clientH, cSock);
          }
          if (fed.app_hex) {
            cRecv += Buffer.from(fed.app_hex, 'hex').toString('utf8');
          }
          if (cSent && allPresent(cRecv, expectedC)) {
            try {
              bridge.bridge_close(clientH);
              flushOut(clientH, cSock);
            } catch (_) {
              // ignore
            }
            cSock.end();
            finish(null);
          }
        } catch (e) {
          cSock.destroy();
          finish(e);
        }
      });
      cSock.on('error', (e) => finish(e));
    });
  });
}

const SUITE_NAMES = {
  'ECC-SM2-SM4-GCM-SM3': 'ECC_SM4_GCM_SM3',
  'ECC-SM2-SM4-CBC-SM3': 'ECC_SM4_CBC_SM3',
  'ECDHE-SM2-SM4-GCM-SM3': 'ECDHE_SM4_GCM_SM3',
  'ECDHE-SM2-SM4-CBC-SM3': 'ECDHE_SM4_CBC_SM3',
};

function checkLoopbackResult(r, suite, mtls) {
  const expectedSuite = SUITE_NAMES[suite] || suite;
  if (r.client_suite !== expectedSuite || r.server_suite !== expectedSuite) {
    throw new Error(
      `loopback suite mismatch for ${suite}: client=${r.client_suite}, server=${r.server_suite}`,
    );
  }
  if (r.client_peer_cn !== 'server.moontlcp.local') {
    throw new Error(
      `loopback client peer_cn mismatch: got ${JSON.stringify(r.client_peer_cn)}`,
    );
  }
  const expectedServerPeer = mtls ? 'client.moontlcp.local' : '';
  if (r.server_peer_cn !== expectedServerPeer) {
    throw new Error(
      `loopback server peer_cn mismatch for ${suite} (mtls=${mtls}): got ${JSON.stringify(r.server_peer_cn)}`,
    );
  }
}

function isExpectedMtlsRejection(err) {
  const msg = String(err && err.message ? err.message : err);
  return /client dual certificates|HandshakeFailure|CertificateRequired|ProtocolError/i.test(
    msg,
  );
}

async function runNegativeMtlsTest(pki) {
  const suite = 'ECDHE-SM2-SM4-GCM-SM3';
  const serverH = mustOk(
    bridge.bridge_new_server_mtls(
      pki.sign_der_hex,
      pki.sign_priv_hex,
      pki.enc_der_hex,
      pki.enc_priv_hex,
      suite,
      uniqueSeed('1111222233334444', 99),
      pki.ca_der_hex,
    ),
    'negative mtls server',
  ).handle;
  const clientH = mustOk(
    bridge.bridge_new_client(
      pki.ca_der_hex,
      suite,
      uniqueSeed('5555666677778888', 99),
    ),
    'negative mtls client',
  ).handle;

  return new Promise((resolve, reject) => {
    let settled = false;
    let srv;
    let cSock;
    let sSockRef;
    const finish = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        if (cSock) cSock.destroy();
      } catch (_) {}
      try {
        if (sSockRef) sSockRef.destroy();
      } catch (_) {}
      try {
        if (srv) srv.close();
      } catch (_) {}
      if (err) reject(err);
      else resolve({ negative_mtls_rejected: true });
    };
    const timer = setTimeout(
      () => finish(new Error('negative mTLS test timed out')),
      30000,
    );
    srv = net.createServer((sSock) => {
      sSockRef = sSock;
      sSock.on('data', (chunk) => {
        try {
          const fed = mustOk(
            bridge.bridge_feed_in(serverH, chunk.toString('hex')),
            'negative mtls server feed',
          );
          if (fed.failed) {
            finish(null);
            return;
          }
          flushOut(serverH, sSock);
        } catch (e) {
          if (isExpectedMtlsRejection(e)) {
            finish(null);
            return;
          }
          finish(e);
        }
      });
      sSock.on('error', () => {});
    });
    srv.on('error', (e) => finish(e));
    srv.listen(0, '127.0.0.1', () => {
      cSock = net.createConnection(
        { host: '127.0.0.1', port: srv.address().port },
        () => {
          try {
            flushOut(clientH, cSock);
          } catch (e) {
            finish(e);
          }
        },
      );
      cSock.on('data', (chunk) => {
        try {
          const fed = mustOk(
            bridge.bridge_feed_in(clientH, chunk.toString('hex')),
            'negative mtls client feed',
          );
          if (fed.failed) {
            finish(null);
            return;
          }
          flushOut(clientH, cSock);
        } catch (e) {
          if (isExpectedMtlsRejection(e)) {
            finish(null);
            return;
          }
          finish(e);
        }
      });
      cSock.on('error', () => {});
      cSock.on('close', () => {
        if (!settled) {
          finish(new Error('negative mTLS connection closed without failure'));
        }
      });
    });
  });
}

async function runSelfTest() {
  const pki = mustOk(
    bridge.bridge_gen_test_pki('20260400deadbeef'),
    'gen_test_pki',
  );
  const results = [];

  // 1. ECC suites (existing baseline) + ECDHE mTLS suites.
  for (const suite of [
    'ECC-SM2-SM4-GCM-SM3',
    'ECC-SM2-SM4-CBC-SM3',
    'ECDHE-SM2-SM4-GCM-SM3',
    'ECDHE-SM2-SM4-CBC-SM3',
  ]) {
    const mtls = suite.startsWith('ECDHE');
    const messages = [`SELF-TEST-PING-${suite}\n`];
    const replies = [`SELF-TEST-PONG-${suite}\n`];
    const r = await runLoopbackConnection({
      pki,
      suite,
      mtls,
      messages,
      replies,
      index: results.length,
    });
    checkLoopbackResult(r, suite, mtls);
    results.push(r);
  }

  // 2. Long connection: 8 application records over one ECDHE mTLS session.
  {
    const suite = 'ECDHE-SM2-SM4-GCM-SM3';
    const messages = buildMessages(8, `LONG-PING-${suite}`, null);
    const replies = buildMessages(8, `LONG-PONG-${suite}`, null);
    const r = await runLoopbackConnection({
      pki,
      suite,
      mtls: true,
      messages,
      replies,
      index: results.length,
    });
    checkLoopbackResult(r, suite, true);
    results.push(r);
  }

  // 3. Multi-connection stress: 4 concurrent ECDHE mTLS sessions.
  {
    const suite = 'ECDHE-SM2-SM4-GCM-SM3';
    const conns = await Promise.all(
      Array.from({ length: 4 }, (_, i) =>
        runLoopbackConnection({
          pki,
          suite,
          mtls: true,
          messages: buildMessages(2, `MULTI-${i}-PING`, null),
          replies: buildMessages(2, `MULTI-${i}-PONG`, null),
          index: results.length + i,
        }),
      ),
    );
    for (const r of conns) checkLoopbackResult(r, suite, true);
    results.push(...conns);
  }

  // 4. Negative mTLS: client without dual certs must be rejected by mTLS server.
  results.push(await runNegativeMtlsTest(pki));

  return results;
}

const args = parseArgs(process.argv);
try {
  if (args.mode === 'client') {
    const res = await runClient(args);
    process.stdout.write(`RESULT ${JSON.stringify(res)}\n`);
  } else if (args.mode === 'server') {
    const res = await runServer(args);
    process.stdout.write(`RESULT ${JSON.stringify(res)}\n`);
  } else if (args.mode === 'self-test') {
    const res = await runSelfTest();
    process.stdout.write(`RESULT ${JSON.stringify(res)}\n`);
  } else {
    console.error(
      'Usage: tongsuo_peer.mjs --mode <client|server|self-test> ...',
    );
    process.exit(2);
  }
} catch (err) {
  console.error(err?.stack || String(err));
  process.exit(1);
}
