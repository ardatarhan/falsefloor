import test from 'node:test';
import assert from 'node:assert/strict';
import { downloadVault, registerTransfers, uploadVault } from '../extension/src/vault-transfer.js';

const size = 2 ** 21;
const popup = 'moz-extension://local/src/popup.html';
function event() {
  const listeners = new Set();
  return {addListener:fn => listeners.add(fn), removeListener:fn => listeners.delete(fn),
    emit(value) { for (const fn of listeners) fn(value); }};
}

// Model asynchronous, serialized Port delivery, including remote-only disconnect events.
function transport(callbacks, {sender = {id:'local', url:popup + '#restore'}, intercept} = {}) {
  const runtime = {id:'local', getURL:path => 'moz-extension://local/' + path, onConnect:event(),
    connect({name}) {
      let closed = false;
      let outstanding = false;
      const port = () => ({name, onMessage:event(), onDisconnect:event()});
      const client = port(), server = {...port(), sender};
      for (const [from, to] of [[client, server], [server, client]]) {
        from.disconnect = () => {
          if (closed) return;
          closed = true;
          queueMicrotask(() => to.onDisconnect.emit());
        };
        from.postMessage = message => {
          if (closed) throw new Error('Port closed');
          if (from === client && outstanding) throw new Error('Unacknowledged frame');
          outstanding = from === client;
          const serialized = JSON.stringify(message);
          if (serialized.length > 2 ** 21) throw new Error('Oversized frame');
          const frame = JSON.parse(serialized);
          queueMicrotask(() => {
            intercept?.(frame, server);
            if (!closed) to.onMessage.emit(frame);
          });
        };
      }
      queueMicrotask(() => runtime.onConnect.emit(server));
      return client;
    }};
  const api = {runtime};
  registerTransfers(api, callbacks);
  return api;
}

test('multi-frame backups preserve byte offsets and wait for the final import outcome', async () => {
  const source = new Uint8Array(size + 5).subarray(5);
  for (let i = 0; i < size; i++) source[i] = (i ^ (i >> 15)) & 255;
  const meta = {mode:'restore', password:'test only'};
  let received;
  const result = {ok:false, error:'Lock first'};
  const api = transport({
    async exportVault() { await new Promise(resolve => setImmediate(resolve)); return source; },
    async importVault(options, bytes) {
      await new Promise(resolve => setImmediate(resolve));
      received = {options, bytes};
      return result;
    },
  });
  const downloaded = await downloadVault(api);
  assert.deepEqual(downloaded, source);
  assert.deepEqual(await uploadVault(api, new Blob([downloaded]), meta), result);
  assert.deepEqual(received, {options:meta, bytes:source});
});

test('a stale acknowledgement stops the upload before commit; a fresh transfer succeeds', async () => {
  let writes = 0;
  let stale = true;
  const api = transport({async importVault() { return {ok:true, revision:++writes}; }}, {
    intercept(frame) {
      if (stale && !frame.data && frame.offset > 0) frame.offset = 0;
    },
  });
  const file = new Blob([new Uint8Array(size)]);
  await assert.rejects(uploadVault(api, file, {}));
  stale = false;
  assert.deepEqual(await uploadVault(api, file, {}), {ok:true, revision:1});
});
test('only the extension popup can obtain a vault', async () => {
  let reads = 0;
  for (const sender of [{id:'foreign', url:popup}, {id:'local', url:popup + '.other'},
    {id:'local', url:'https://example.org/src/popup.html'}, {id:'local'}]) {
    const api = transport({async exportVault() { reads++; return new Uint8Array(size); }}, {sender});
    await assert.rejects(downloadVault(api));
  }
  assert.equal(reads, 0);
});

test('invalid sizes, out-of-order frames, short data and dropped ports never commit a partial upload', async () => {
  let writes = 0;
  const callbacks = {async importVault() { writes++; return {ok:true}; }};
  await assert.rejects(uploadVault(transport(callbacks), new Blob(['short']), {}));
  const file = new Blob([new Uint8Array(size)]);
  for (const disrupt of [frame => frame.size++, frame => frame.offset++,
    frame => frame.data = frame.data.slice(4), (_, port) => port.disconnect()]) {
    const api = transport(callbacks, {intercept(frame, port) {
      if (frame.data && frame.offset > 0) disrupt(frame, port);
    }});
    await assert.rejects(uploadVault(api, file, {}));
  }
  assert.equal(writes, 0);
});

test('download rejects invalid export sizes, callback errors and inconsistent chunk offsets', async () => {
  await assert.rejects(downloadVault(transport({exportVault:async () => new Uint8Array(12)})));
  await assert.rejects(downloadVault(transport({async exportVault() { throw new Error('Locked'); }})), /Locked/);
  const api = transport({exportVault:async () => new Uint8Array(size)}, {intercept(frame) {
    if (frame.data && frame.offset > 0) frame.offset = 0;
  }});
  await assert.rejects(downloadVault(api));
});
