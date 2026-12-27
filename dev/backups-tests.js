// Only run on the dev server's isolated origin, never in the extension database.
if (location.hostname !== '127.0.0.1') throw Error('Run using the loopback test server.');
let summary;
try {
  await import('/tests/backups.test.mjs');
  summary = '1/1 PASSED\nPASS IndexedDB retention, rollback, corruption, panic policy and reset';
} catch (error) {
  summary = `0/1 PASSED\nFAIL ${error.stack || error.message}`;
}
document.getElementById('out').textContent = summary;
await fetch('/dev/results?name=backups', {method:'POST', body:summary});
