import { base64ToBytes, bytesToBase64, validContainerSize } from './crypto.js';

const PORT = 'vault-transfer';
const CHUNK = 768 * 1024; // 1 MiB after base64, including on JSON-only runtimes.

function check(condition) {
  if (!condition) throw new Error('Invalid vault transfer.');
}

function receive(frame, bytes, offset) {
  check(frame.offset === offset && validContainerSize(frame.size));
  check(!bytes || frame.size === bytes.length);
  const length = Math.min(CHUNK, frame.size - offset);
  check(typeof frame.data === 'string' && frame.data.length === 4 * Math.ceil(length / 3));
  const chunk = base64ToBytes(frame.data);
  check(chunk.length === length);
  bytes ??= new Uint8Array(frame.size);
  bytes.set(chunk, offset);
  return bytes;
}

export function registerTransfers(api, {exportVault, importVault}) {
  api.runtime.onConnect.addListener(port => {
    if (port.name !== PORT) return;
    const sender = port.sender;
    if (!sender?.id || sender.id !== api.runtime.id || sender.url?.split('#', 1)[0] !== api.runtime.getURL('src/popup.html')) {
      port.disconnect();
      return;
    }

    let bytes, direction, heartbeat;
    let offset = 0;
    let busy = false, closed = false;

    function close() {
      closed = true;
      clearInterval(heartbeat);
      bytes = null;
      port.onMessage.removeListener(handle);
      port.onDisconnect.removeListener(close);
    }

    function send(message) {
      if (closed) return;
      try { port.postMessage(message); }
      catch { close(); port.disconnect(); }
    }

    // A queued vault read or restore can outlast the MV3 worker idle interval.
    async function run(callback) {
      heartbeat = setInterval(() => send({pending:true}), 20000);
      try { return await callback(); }
      finally { clearInterval(heartbeat); }
    }

    async function handle(frame) {
      if (busy) {
        close();
        port.disconnect();
        return;
      }
      busy = true;
      try {
        direction ??= frame.type;
        check(frame.type === direction && frame.offset === offset);
        if (direction === 'download') {
          if (!bytes) {
            const source = await run(exportVault);
            if (closed) return;
            check(source instanceof Uint8Array && validContainerSize(source.length));
            bytes = source;
          }
          const chunk = bytes.subarray(offset, offset + CHUNK);
          send({offset, size:bytes.length, data:bytesToBase64(chunk)});
          offset += chunk.length;
        } else {
          check(direction === 'upload');
          bytes = receive(frame, bytes, offset);
          offset = Math.min(offset + CHUNK, bytes.length);
          if (offset === bytes.length) {
            const result = await run(() => importVault(frame.meta, bytes));
            send({offset, result});
          } else {
            send({offset});
          }
        }
        // The popup disconnects after delivery; disconnecting here can discard the reply.
        if (!closed && offset === bytes.length) close();
      } catch (error) {
        send({error:error?.message || 'Vault transfer failed.'});
        close();
      } finally {
        busy = false;
      }
    }
    port.onDisconnect.addListener(close);
    port.onMessage.addListener(handle);
  });
}

// One outstanding request at a time: the next read or slice requires the previous ACK.
async function transfer(api, work) {
  const port = api.runtime.connect({name:PORT});
  let pending, disconnected;
  function disconnect() {
    disconnected = new Error(port.error?.message || api.runtime.lastError?.message || 'Vault transfer interrupted.');
    pending?.reject(disconnected);
  }
  function reply(message) {
    if (!pending || message?.pending) return;
    if (message?.error) pending.reject(new Error(message.error));
    else pending.resolve(message);
    pending = null;
  }
  function request(frame) {
    if (disconnected) throw disconnected;
    return new Promise((resolve, reject) => {
      pending = {resolve, reject};
      port.postMessage(frame);
    });
  }
  port.onDisconnect.addListener(disconnect);
  port.onMessage.addListener(reply);
  try { return await work(request); }
  finally {
    port.onMessage.removeListener(reply);
    port.onDisconnect.removeListener(disconnect);
    if (!disconnected) port.disconnect();
  }
}

export function downloadVault(api) {
  return transfer(api, async request => {
    let bytes;
    for (let offset = 0; !bytes || offset < bytes.length; offset += CHUNK) {
      bytes = receive(await request({type:'download', offset}), bytes, offset);
    }
    return bytes;
  });
}

export async function uploadVault(api, file, meta) {
  const size = file.size;
  check(validContainerSize(size));
  return transfer(api, async request => {
    for (let offset = 0; offset < size; offset += CHUNK) {
      const end = Math.min(offset + CHUNK, size);
      const chunk = new Uint8Array(await file.slice(offset, end).arrayBuffer());
      const frame = {type:'upload', offset, size, data:bytesToBase64(chunk)};
      if (end === size) frame.meta = meta;
      const response = await request(frame);
      check(response.offset === end);
      if (end === size) {
        check(typeof response.result?.ok === 'boolean');
        return response.result;
      }
    }
  });
}
