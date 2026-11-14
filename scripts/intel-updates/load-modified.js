// ZeroSweep CVE Phase 4 auto-update: NVD 2.0 MODIFIED feed loader.
// Unlike the Phase 1 year backfill (createMany + skipDuplicates — a
// modified record must UPDATE what is already stored), every parsed
// CVE is applied in its own transaction: VulnerabilityRecord/CveRecord
// are upserted; CvssAssessment rows, weakness mappings and version
// ranges are REPLACED for the source being loaded, while affected
// products are upserted — the same field mapping, provenance shape and
// per-source semantics as FeedImportService.importNvd (which likewise
// upserts products and replaces only ranges; see the in-code note on
// why products are never deleted).
// Other sources' rows for the same CVE are preserved. Idempotent:
// re-running the same feed leaves the same final state.
// Usage:
//   node load-modified.js <nvdcve-2.0-modified.json[.gz]> [--limit N]
// Env: DATABASE_URL (target DB, read by the @zerosweep/database
//      singleton), ZS_API_PACKAGE (module-resolution fallback anchor,
//      default /app/apps/api/package.json), SLICE (parse slice size,
//      default 1500 — the governed parser caps a document at
//      25 MB / 50k records, so the feed is parsed in slices).
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const { createRequire } = require('module');

function loadModule(name) {
  try { return require(name); } catch { /* not resolvable from here */ }
  return createRequire(process.env.ZS_API_PACKAGE || '/app/apps/api/package.json')(name);
}

const SDK = loadModule('@zerosweep/security-sdk');
const { parseNvdFeed, snapshotChecksum, selectPreferredCvss } = SDK;

const file = process.argv[2];
const limitIdx = process.argv.indexOf('--limit');
const LIMIT = limitIdx >= 0 ? parseInt(process.argv[limitIdx + 1], 10) : null;
const SLICE = parseInt(process.env.SLICE || '1500', 10);
// Deliberately low: each record holds one pooled connection for its
// whole interactive transaction (~12 sequential writes); high
// concurrency starves the pool and transaction starts time out.
const CONCURRENCY = parseInt(process.env.ZS_CONCURRENCY || '3', 10);
const SOURCE = 'NVD';

if (!file) { console.error('usage: node load-modified.js <feed.json[.gz]> [--limit N]'); process.exit(2); }
if (limitIdx >= 0 && (!Number.isInteger(LIMIT) || LIMIT < 1)) { console.error('--limit must be a positive integer'); process.exit(2); }

const uniqBy = (rows, keyFn) => {
  const seen = new Set();
  return rows.filter((r) => {
    const k = keyFn(r);
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
};

async function applyRecord(prisma, rec, checksum, observedAt) {
  const c = rec.cve;
  const existing = await prisma.vulnerabilityRecord.findUnique({
    where: { cveId: c.cveId }, select: { id: true },
  });
  const provenance = {
    description: { source: SOURCE, at: observedAt },
    cvss: { source: SOURCE, at: observedAt },
    affectedProducts: { source: SOURCE, at: observedAt },
    snapshotOrigin: 'OPERATOR_SNAPSHOT', snapshotChecksum: checksum,
  };
  await prisma.$transaction(async (tx) => {
    await tx.vulnerabilityRecord.upsert({
      where: { cveId: c.cveId },
      update: {
        status: c.status, description: c.description,
        publishedAt: c.publishedAt ? new Date(c.publishedAt) : undefined,
        modifiedAt: c.modifiedAt ? new Date(c.modifiedAt) : undefined,
        provenance, source: SOURCE, snapshotChecksum: checksum,
      },
      create: {
        cveId: c.cveId, status: c.status, description: c.description,
        publishedAt: c.publishedAt ? new Date(c.publishedAt) : undefined,
        modifiedAt: c.modifiedAt ? new Date(c.modifiedAt) : undefined,
        provenance, source: SOURCE, snapshotChecksum: checksum,
      },
    });
    // Legacy P11 record stays coherent for the existing CVE surfaces.
    const preferred = selectPreferredCvss(rec.cvss);
    await tx.cveRecord.upsert({
      where: { cveId: c.cveId },
      update: {
        description: c.description, cweIds: c.cweIds, references: c.references, source: SOURCE,
        lastSyncedAt: new Date(),
        ...(preferred ? { cvssScore: preferred.baseScore, cvssVector: preferred.vector ?? null, cvssVersion: preferred.version } : {}),
      },
      create: {
        cveId: c.cveId, description: c.description, cweIds: c.cweIds, references: c.references, source: SOURCE,
        lastSyncedAt: new Date(),
        ...(preferred ? { cvssScore: preferred.baseScore, cvssVector: preferred.vector ?? null, cvssVersion: preferred.version } : {}),
      },
    });
    // Child rows are replaced for the source(s) this record carries —
    // a newer snapshot supersedes ITS OWN rows; other sources' rows
    // for the same CVE are preserved (mirrors the service's ranges rule).
    const cvssRows = uniqBy(
      rec.cvss.map((a) => ({
        cveId: c.cveId, version: a.version, vector: a.vector ?? null, baseScore: a.baseScore,
        severity: a.severity ?? null, source: a.source, observedAt: new Date(),
      })),
      (r) => `${r.version}|${r.source}`,
    );
    const cvssSources = [...new Set(cvssRows.map((r) => r.source))];
    if (cvssSources.length) await tx.cvssAssessment.deleteMany({ where: { cveId: c.cveId, source: { in: cvssSources } } });
    if (cvssRows.length) await tx.cvssAssessment.createMany({ data: cvssRows });

    await tx.vulnerabilityWeaknessMapping.deleteMany({ where: { cveId: c.cveId, source: SOURCE } });
    const mappingRows = uniqBy(c.cweIds.map((cweId) => ({ cveId: c.cveId, cweId, source: SOURCE })), (r) => r.cweId);
    if (mappingRows.length) await tx.vulnerabilityWeaknessMapping.createMany({ data: mappingRows });

    await tx.affectedVersionRange.deleteMany({ where: { cveId: c.cveId, source: SOURCE } });
    // Products are UPSERTED, never deleted — exactly like the governed
    // service. (Deleting them is also a performance trap: ranges hold
    // an unindexed FK to products, so every product deleteMany forces
    // a sequential scan of the multi-million-row ranges table to
    // enforce ON DELETE SET NULL — measured live: write transactions
    // timing out at 30-46s. The service's semantics keep stale product
    // rows; only ranges are replaced per source.)
    const productRows = uniqBy(
      rec.affectedProducts.map((p) => ({
        cveId: c.cveId, vendor: p.vendor, product: p.product,
        identifier: p.identifier, identifierType: p.identifierType, source: SOURCE,
      })),
      (r) => `${r.vendor}|${r.product}|${r.identifier ?? ''}`,
    );
    for (const p of productRows) {
      await tx.vulnerabilityAffectedProduct.upsert({
        where: { cveId_vendor_product_identifier: { cveId: p.cveId, vendor: p.vendor, product: p.product, identifier: p.identifier } },
        update: {},
        create: p,
      });
    }
    const rangeRows = uniqBy(
      rec.ranges.map((r) => ({
        cveId: c.cveId, vendor: r.vendor, product: r.product, ecosystem: r.ecosystem ?? null,
        introducedVersion: r.introducedVersion ?? null, fixedVersion: r.fixedVersion ?? null,
        lastAffectedVersion: r.lastAffectedVersion ?? null, rangeExpression: r.rangeExpression ?? null,
        confidence: r.confidence, source: SOURCE,
      })),
      (r) => [r.vendor, r.product, r.rangeExpression, r.introducedVersion || '', r.fixedVersion || '', r.lastAffectedVersion || ''].join('|'),
    );
    if (rangeRows.length) {
      const prods = await tx.vulnerabilityAffectedProduct.findMany({
        where: { cveId: c.cveId }, select: { id: true, vendor: true, product: true },
      });
      const byKey = new Map(prods.map((p) => [`${p.vendor}|${p.product}`, p.id]));
      for (const r of rangeRows) r.affectedProductId = byKey.get(`${r.vendor}|${r.product}`) ?? null;
      await tx.affectedVersionRange.createMany({ data: rangeRows });
    }
  }, { maxWait: 15000, timeout: 60000 });
  return existing ? 'updated' : 'inserted';
}

async function main() {
  const raw = fs.readFileSync(file);
  const text = file.endsWith('.gz') ? zlib.gunzipSync(raw).toString('utf8') : raw.toString('utf8');
  const checksum = snapshotChecksum(text);
  const observedAt = new Date().toISOString();
  const feed = JSON.parse(text);
  let vulns = feed.vulnerabilities;
  if (!Array.isArray(vulns)) { console.error('no vulnerabilities array'); process.exit(1); }
  const feedTotal = vulns.length;
  if (LIMIT) vulns = vulns.slice(0, LIMIT);
  console.log(`FEED ${path.basename(file)} records=${feedTotal}${LIMIT ? ` limit=${LIMIT} loading=${vulns.length}` : ''} checksum=${checksum.slice(0, 16)}...`);

  const prisma = loadModule('@zerosweep/database').prisma;
  if (!prisma) { console.error('@zerosweep/database prisma singleton missing'); process.exit(1); }

  const totals = { parsed: 0, rejected: 0, inserted: 0, updated: 0, failed: 0 };
  const t0 = Date.now();
  for (let i = 0; i < vulns.length; i += SLICE) {
    const doc = JSON.stringify({ vulnerabilities: vulns.slice(i, i + SLICE) });
    const parsed = parseNvdFeed(doc, observedAt, SOURCE);
    totals.rejected += parsed.rejected.length;
    for (let j = 0; j < parsed.records.length; j += CONCURRENCY) {
      const chunk = parsed.records.slice(j, j + CONCURRENCY);
      const results = await Promise.all(chunk.map(async (rec) => {
        try { return await applyRecord(prisma, rec, checksum, observedAt); }
        catch (e) {
          totals.failed++;
          if (totals.failed <= 5) console.error(`record ${rec.cve.cveId} FAILED:`, e.message);
          return null;
        }
      }));
      for (const r of results) {
        if (r === 'inserted') totals.inserted++;
        else if (r === 'updated') totals.updated++;
      }
    }
    totals.parsed += parsed.records.length;
    console.log(`slice ${Math.floor(i / SLICE) + 1}/${Math.ceil(vulns.length / SLICE)} parsed=${totals.parsed} inserted=${totals.inserted} updated=${totals.updated} failed=${totals.failed} elapsed=${((Date.now() - t0) / 1000).toFixed(0)}s`);
  }

  // Sync state reflects the post-load table, not just this feed: a
  // modified-feed run must not shrink the recorded corpus size.
  const recordCount = await prisma.vulnerabilityRecord.count();
  await prisma.intelligenceSyncState.upsert({
    where: { source: SOURCE },
    update: { status: 'SYNCED', lastAttemptAt: new Date(), lastSuccessAt: new Date(), checksum, recordCount },
    create: { source: SOURCE, status: 'SYNCED', lastAttemptAt: new Date(), lastSuccessAt: new Date(), checksum, recordCount },
  }).catch((e) => console.log('syncState upsert skipped:', e.message));
  await prisma.vulnerabilityIntelProviderHealth.upsert({
    where: { provider: SOURCE },
    update: { status: 'OK', lastSuccessAt: new Date(), freshness: 'CURRENT', detail: `modified-feed update (${totals.updated} updated, ${totals.inserted} new of ${totals.parsed} parsed)` },
    create: { provider: SOURCE, status: 'OK', lastSuccessAt: new Date(), freshness: 'CURRENT', detail: `modified-feed update (${totals.updated} updated, ${totals.inserted} new of ${totals.parsed} parsed)` },
  }).catch((e) => console.log('providerHealth upsert skipped:', e.message));
  await prisma.$disconnect().catch(() => undefined);
  console.log('DONE', JSON.stringify(totals), `elapsed=${((Date.now() - t0) / 1000).toFixed(0)}s`);
  if (totals.failed) process.exit(1);
}

main().catch((e) => { console.error('FAILED:', e); process.exit(1); });
