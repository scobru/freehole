// IPFS transfer through a fake relay: the file arrives, and the relay sees neither code nor name.
import assert from 'node:assert/strict';
import { WormholeCore, WormholeStatus } from './web/src/shared/wormhole-core.js';

const transfers = new Map();
const seen = [];
let uploaded;

globalThis.fetch = async (url, { method = 'GET', body } = {}) => {
  const { pathname } = new URL(url);
  seen.push(url, typeof body === 'string' ? body : '');
  if (pathname === '/health') return new Response('OK');
  if (pathname === '/api/v1/ipfs/upload') {
    uploaded = body.get('file');
    seen.push(uploaded.name);
    return Response.json({ success: true, file: { hash: 'QmFile' } });
  }
  if (pathname === '/api/v1/ipfs/cat/QmFile') return new Response(uploaded);

  const [, id, reply] = pathname.match(/^\/api\/v1\/wormhole\/([0-9a-f]{64})(\/reply)?$/);
  const transfer = transfers.get(id);
  if (method === 'POST' && !reply) {
    transfers.set(id, JSON.parse(body));
    return Response.json({ success: true }, { status: 201 });
  }
  if (!transfer) return Response.json({ error: 'Transfer not found' }, { status: 404 });
  if (method === 'POST') {
    transfer.reply = JSON.parse(body).data;
    return Response.json({ success: true }, { status: 201 });
  }
  if (reply) await new Promise((resolve) => setTimeout(resolve, 20));
  return Response.json(reply ? { reply: transfer.reply } : { data: transfer.data });
};

function run(status, start) {
  return new Promise((resolve, reject) => {
    const core = new WormholeCore({
      onStatusChange: (event) => {
        if (event.status === status) resolve(event);
        if (event.status === WormholeStatus.ERROR) reject(new Error(event.message));
      },
    });
    start(core);
  });
}

const relay = 'https://relay.test';
let sent;
const completed = run(WormholeStatus.COMPLETED, (core) => {
  sent = core.send({
    file: new Blob(['secret content']),
    filename: 'payslip.pdf',
    size: 14,
    type: 'application/pdf',
    relayUrl: `${relay}/`,
    mode: 'ipfs',
  });
});
const code = await sent;

const { fileData } = await run(WormholeStatus.DOWNLOADED, (core) =>
  core.receive(` ${code.toUpperCase()} `, relay, 'ipfs')
);
assert.equal(await fileData.blob.text(), 'secret content');
assert.equal(fileData.filename, 'payslip.pdf');
await completed;

assert.ok(!seen.join('\n').includes(code), 'the relay never sees the code');
assert.ok(!seen.join('\n').includes('payslip'), 'the relay never sees the file name');
assert.equal([...transfers.values()][0].cid, 'QmFile', 'the relay knows which file to unpin');

await assert.rejects(
  run(WormholeStatus.DOWNLOADED, (core) => core.receive('aaaa-bbbb-cccc-dddd', relay, 'ipfs')),
  /No transfer found/
);
console.log('✅ Rendezvous test passed');
process.exit(0);
