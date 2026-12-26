// The browser's bulk erase APIs cannot express which records made it into a slot.
// Only remove previously captured records that still match after the disk commit.
export async function removeSavedCookies(api, records, compact) {
  let skipped = 0;
  for (const record of records) {
    const {d, p, n, s, st, pk, fpd} = record;
    const query = {url: `${s ? 'https' : 'http'}://${d.replace(/^\./, '')}${p || '/'}`, name:n};
    if (st) query.storeId = st;
    if (pk) query.partitionKey = pk;
    if (fpd) query.firstPartyDomain = fpd;
    try {
      const current = await api.cookies.get(query);
      if (!current) continue;
      if (JSON.stringify(compact(current)) !== JSON.stringify(record) || !await api.cookies.remove(query)) skipped++;
    } catch { skipped++; }
  }
  return skipped;
}

export async function removeSavedHistory(api, records) {
  if (!records.length) return 0;
  const latest = await api.history.search({text:'', startTime:0, maxResults:2000});
  const current = new Map(latest.map(item => [item.url, item]));
  let skipped = 0;
  for (const {url, lastVisitTime, visitCount} of records) {
    const entry = current.get(url);
    // deleteUrl also deletes older visits; one saved summary cannot replace them.
    if (!entry || entry.lastVisitTime !== lastVisitTime || entry.visitCount !== 1 || visitCount !== 1) {
      skipped++;
      continue;
    }
    try { await api.history.deleteUrl({url}); } catch { skipped++; }
  }
  return skipped;
}
