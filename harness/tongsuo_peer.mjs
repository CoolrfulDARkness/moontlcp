#!/usr/bin/env node
/**
 * Real-TCP Node.js peer driver for MoonTLCP <-> Tongsuo (enable-ntls) TLCP 1.1
 * bidirectional interoperability testing.
 *
 * Modes:
 *   --mode client   Connect to external TLCP server (e.g. `tongsuo s_server -enable_ntls`)
 *   --mode server   Listen on TCP for external TLCP client (e.g. `tongsuo s_client -enable_ntls -ntls`)
 *   --mode self-test  Run pure MoonTLCP client <-> MoonTLCP server real-TCP loopback for GCM + CBC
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

async function runClient(args) {
  const caDerHex = fs.readFileSync(args['ca-der']).toString('hex');
  const suite = args.suite;
  const host = args.host || '127.0.0.1';
  const port = Number(args.port);
  const sendMsg = args.send || 'HELLO-FROM-MOONTCLP-CLIENT\n';
  const expectMsg = args.expect || '';
  const seedHex = args.seed || '11223344556677889900aabbccddeeff';
  const timeoutMs = Number(args.timeout || 15000);

  const created = mustOk(
    bridge.bridge_new_client(caDerHex, suite, seedHex),
    'new_client',
  );
  const handle = created.handle;

  return new Promise((resolve, reject) => {
    let sentApp = false;
    let receivedText = '';
    let negotiatedSuite = '';
    let settled = false;

    const finish = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      if (err) reject(err);
      else resolve({ suite: negotiatedSuite, received: receivedText });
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
        flushOut(handle, socket);

        if (fed.established && !sentApp) {
          sentApp = true;
          mustOk(bridge.bridge_send_app(handle, sendMsg), 'client send_app');
          flushOut(handle, socket);
        }

        if (fed.app_hex && fed.app_hex.length > 0) {
          receivedText += Buffer.from(fed.app_hex, 'hex').toString('utf8');
        }

        if (sentApp && (!expectMsg || receivedText.includes(expectMsg))) {
          try {
            bridge.bridge_close(handle);
            flushOut(handle, socket);
          } catch (_) {
            // ignore close_notify errors if peer closed first
          }
          socket.end();
          finish(null);
        } else if (fed.peer_closed) {
          if (sentApp && (!expectMsg || receivedText.includes(expectMsg))) {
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
        if (sentApp && (!expectMsg || receivedText.includes(expectMsg))) {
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

async function runServer(args) {
  const signDerHex = fs.readFileSync(args['sign-der']).toString('hex');
  const encDerHex = fs.readFileSync(args['enc-der']).toString('hex');
  const signPrivHex = args['sign-priv-hex'];
  const encPrivHex = args['enc-priv-hex'];
  const suite = args.suite;
  const host = args.host || '127.0.0.1';
  const port = Number(args.port || 0);
  const replyMsg = args.reply || 'HELLO-FROM-MOONTCLP-SERVER\n';
  const expectMsg = args.expect || '';
  const seedHex = args.seed || 'ffeeddccbbaa00998877665544332211';
  const timeoutMs = Number(args.timeout || 15000);

  const created = mustOk(
    bridge.bridge_new_server(
      signDerHex,
      signPrivHex,
      encDerHex,
      encPrivHex,
      suite,
      seedHex,
    ),
    'new_server',
  );
  const handle = created.handle;

  return new Promise((resolve, reject) => {
    let replied = false;
    let receivedText = '';
    let negotiatedSuite = '';
    let settled = false;

    const server = net.createServer((socket) => {
      socket.on('data', (chunk) => {
        try {
          const fed = mustOk(
            bridge.bridge_feed_in(handle, chunk.toString('hex')),
            'server feed_in',
          );
          if (fed.suite) negotiatedSuite = fed.suite;
          flushOut(handle, socket);

          if (fed.app_hex && fed.app_hex.length > 0) {
            receivedText += Buffer.from(fed.app_hex, 'hex').toString('utf8');
          }

          if (
            fed.established &&
            !replied &&
            (!expectMsg || receivedText.includes(expectMsg))
          ) {
            replied = true;
            mustOk(bridge.bridge_send_app(handle, replyMsg), 'server send_app');
            flushOut(handle, socket);
            // Send close_notify cleanly after flushing reply
            setTimeout(() => {
              if (!settled) {
                try {
                  bridge.bridge_close(handle);
                  flushOut(handle, socket);
                } catch (_) {
                  // ignore if peer already closed
                }
                socket.end();
                finish(null);
              }
            }, 150);
          } else if (fed.peer_closed) {
            if (replied) finish(null);
            else {
              finish(
                new Error(
                  `client closed early before expected message (received=${JSON.stringify(receivedText)})`,
                ),
              );
            }
          }
        } catch (e) {
          finish(e);
        }
      });

      socket.on('error', (err) => {
        if (!replied) finish(err);
      });
    });

    const finish = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      server.close();
      if (err) reject(err);
      else resolve({ suite: negotiatedSuite, received: receivedText });
    };

    const timer = setTimeout(() => {
      finish(
        new Error(
          `server timeout after ${timeoutMs}ms (replied=${replied}, received=${JSON.stringify(receivedText)})`,
        ),
      );
    }, timeoutMs);

    server.on('error', (err) => finish(err));

    server.listen(port, host, () => {
      const actualPort = server.address().port;
      // Signal readiness to parent orchestrator
      process.stdout.write(`LISTENING ${actualPort}\n`);
    });
  });
}

async function runSelfTest() {
  const pki = mustOk(
    bridge.bridge_gen_test_pki('20260400deadbeef'),
    'gen_test_pki',
  );
  const suites = ['ECC-SM2-SM4-GCM-SM3', 'ECC-SM2-SM4-CBC-SM3'];
  const results = [];

  for (const suite of suites) {
    const serverH = mustOk(
      bridge.bridge_new_server(
        pki.sign_der_hex,
        pki.sign_priv_hex,
        pki.enc_der_hex,
        pki.enc_priv_hex,
        suite,
        '0102030405060708',
      ),
      'self-test server',
    ).handle;
    const clientH = mustOk(
      bridge.bridge_new_client(pki.ca_der_hex, suite, '0807060504030201'),
      'self-test client',
    ).handle;

    const ping = `SELF-TEST-PING-${suite}\n`;
    const pong = `SELF-TEST-PONG-${suite}\n`;

    const summary = await new Promise((resolve, reject) => {
      let sRecv = '';
      let cRecv = '';
      let cSent = false;
      let sSent = false;

      const srv = net.createServer((sSock) => {
        sSock.on('data', (chunk) => {
          try {
            const fed = mustOk(
              bridge.bridge_feed_in(serverH, chunk.toString('hex')),
              's feed',
            );
            flushOut(serverH, sSock);
            if (fed.app_hex) {
              sRecv += Buffer.from(fed.app_hex, 'hex').toString('utf8');
            }
            if (fed.established && !sSent && sRecv.includes(ping)) {
              sSent = true;
              mustOk(bridge.bridge_send_app(serverH, pong), 's send');
              flushOut(serverH, sSock);
            }
          } catch (e) {
            srv.close();
            reject(e);
          }
        });
      });

      srv.listen(0, '127.0.0.1', () => {
        const port = srv.address().port;
        const cSock = net.createConnection({ host: '127.0.0.1', port }, () => {
          try {
            flushOut(clientH, cSock);
          } catch (e) {
            srv.close();
            reject(e);
          }
        });
        cSock.on('data', (chunk) => {
          try {
            const fed = mustOk(
              bridge.bridge_feed_in(clientH, chunk.toString('hex')),
              'c feed',
            );
            flushOut(clientH, cSock);
            if (fed.established && !cSent) {
              cSent = true;
              mustOk(bridge.bridge_send_app(clientH, ping), 'c send');
              flushOut(clientH, cSock);
            }
            if (fed.app_hex) {
              cRecv += Buffer.from(fed.app_hex, 'hex').toString('utf8');
            }
            if (cSent && cRecv.includes(pong)) {
              bridge.bridge_close(clientH);
              flushOut(clientH, cSock);
              cSock.end();
              srv.close();
              resolve({ suite: fed.suite, client_got: cRecv.trim(), server_got: sRecv.trim() });
            }
          } catch (e) {
            cSock.destroy();
            srv.close();
            reject(e);
          }
        });
        cSock.on('error', (e) => {
          srv.close();
          reject(e);
        });
      });
    });
    results.push(summary);
  }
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
    console.error('Usage: tongsuo_peer.mjs --mode <client|server|self-test> ...');
    process.exit(2);
  }
} catch (err) {
  console.error(err?.stack || String(err));
  process.exit(1);
}
