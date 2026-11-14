// ZeroSweep CVE Phase 4 auto-update: CISA KEV + FIRST EPSS loader.
// Parses with the SAME governed parsers as FeedImportService
// (@zerosweep/security-sdk parseKevCatalog / parseEpssCsv), then writes
// in batches with createMany(skipDuplicates), mirroring the Phase 3
// bulk load. EPSS is parsed in 25,000-row documents because the
// governed parser has a deliberate 50,000-record / 25 MB per-document
// cap; each slice retains the source score-date comment so every
// parsed point keeps its real date. Idempotent.
// Usage:
//   node load-kev-epss.js <kev.json> <epss.csv.gz> [--parse-only]
// Env: DATABASE_URL (target DB, read by the @zerosweep/database
//      singleton), ZS_API_PACKAGE (module-resolution fallback anchor,
//      default /app/apps/api/package.json).
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const { createRequire } = require('module');

function loadModule(name) {
  try { return require(name); } catch { /* not resolvable from here */ }
  return createRequire(process.env.ZS_API_PACKAGE || '/app/apps/api/package.json')(name);
}

const SDK = loadModule('@zerosweep/security-sdk');
const { parseKevCatalog, parseEpssCsv, snapshotChecksum } = SDK;

const kevFile = process.argv[2];
const epssFile = process.argv[3];
const parseOnly = process.argv.includes('--parse-only');
const KEV_SOURCE = 'CISA_KEV';
const EPSS_SOURCE = 'FIRST_EPSS';
const EPSS_SLICE = 25000;
const KEV_BATCH = 500;
const EPSS_BATCH = 2000;

if (!kevFile || !epssFile) {
  console.error('usage: node load-kev-epss.js <kev.json> <epss.csv.gz> [--parse-only]');
  process.exit(2);
}

async function insertBatches(prisma, model, rows, batchSize) {
  let inserted = 0;
  for (let i = 0; i < rows.length; i += batchSize) {
    const result = await prisma[model].createMany({
      data: rows.slice(i, i + batchSize),
      skipDuplicates: true,
    });
    inserted += result.count;
  }
  return inserted;
}

async function markSynced(prisma, source, checksum, recordCount, detail) {
  await prisma.intelligenceSyncState.upsert({
    where: { source },
    update: {
      status: 'SYNCED', lastAttemptAt: new Date(), lastSuccessAt: new Date(),
      checksum, recordCount,
    },
    create: {
      source, status: 'SYNCED', lastAttemptAt: new Date(), lastSuccessAt: new Date(),
      checksum, recordCount,
    },
  });
  await prisma.vulnerabilityIntelProviderHealth.upsert({
    where: { provider: source },
    update: {
      status: 'OK', lastSuccessAt: new Date(), freshness: 'CURRENT', detail,
    },
    create: {
      provider: source, status: 'OK', lastSuccessAt: new Date(), freshness: 'CURRENT', detail,
    },
  });
}

async function main() {
  const t0 = Date.now();
  const kevText = fs.readFileSync(kevFile, 'utf8');
  const epssText = zlib.gunzipSync(fs.readFileSync(epssFile)).toString('utf8');
  const kevChecksum = snapshotChecksum(kevText);
  const epssChecksum = snapshotChecksum(epssText);
  const kevCatalog = JSON.parse(kevText);
  console.log(`KEV_SOURCE file=${path.basename(kevFile)} catalogVersion=${kevCatalog.catalogVersion} dateReleased=${kevCatalog.dateReleased} declaredCount=${kevCatalog.count} arrayCount=${kevCatalog.vulnerabilities?.length}`);
  const epssLines = epssText.split(/\r?\n/);
  const metaLine = epssLines.find((line) => line.startsWith('#')) || '';
  const dataLines = epssLines.filter((line) => line.trim() && !line.startsWith('#') && !/^cve,/.test(line));
  console.log(`EPSS_SOURCE file=${path.basename(epssFile)} metadata="${metaLine}" dataLines=${dataLines.length}`);

  let prisma = null;
  if (!parseOnly) {
    prisma = loadModule('@zerosweep/database').prisma;
    if (!prisma) { console.error('@zerosweep/database prisma singleton missing'); process.exit(1); }
  }

  // ---- KEV (one governed-parser document; catalog is ~1.8k records) ----
  const kevParsed = parseKevCatalog(kevText, new Date().toISOString(), KEV_SOURCE);
  const kevRows = kevParsed.records.map((entry) => ({
    cveId: entry.cveId,
    dateAdded: entry.dateAdded ? new Date(`${entry.dateAdded}T00:00:00.000Z`) : null,
    requiredAction: entry.requiredAction ?? null,
    dueDate: entry.dueDate ? new Date(`${entry.dueDate}T00:00:00.000Z`) : null,
    knownRansomwareUse: entry.ransomwareAssociation ?? null,
    vendorProject: entry.vendorProject ?? null,
    product: entry.product ?? null,
    catalogSource: entry.catalogSource,
    status: 'ACTIVE',
    removedAt: null,
    source: KEV_SOURCE,
    lastSyncedAt: new Date(),
  }));
  let kevInserted = 0;
  if (prisma) kevInserted = await insertBatches(prisma, 'kevRecord', kevRows, KEV_BATCH);
  console.log(`KEV parsed=${kevParsed.records.length} rejected=${kevParsed.rejected.length} inserted=${kevInserted} checksum=${kevChecksum.slice(0, 16)}...`);
  if (kevParsed.rejected.length) console.log('KEV_REJECT_SAMPLE', JSON.stringify(kevParsed.rejected.slice(0, 5)));

  // ---- EPSS (governed parser per 25k-row slice) ----
  let epssParsedCount = 0;
  let epssRejectedCount = 0;
  let epssInserted = 0;
  const rejectSamples = [];
  const sliceCount = Math.ceil(dataLines.length / EPSS_SLICE);
  for (let i = 0; i < dataLines.length; i += EPSS_SLICE) {
    const slice = dataLines.slice(i, i + EPSS_SLICE);
    const doc = `${metaLine}\ncve,epss,percentile\n${slice.join('\n')}\n`;
    const parsed = parseEpssCsv(doc, EPSS_SOURCE);
    epssParsedCount += parsed.records.length;
    epssRejectedCount += parsed.rejected.length;
    if (rejectSamples.length < 5 && parsed.rejected.length) rejectSamples.push(...parsed.rejected.slice(0, 5 - rejectSamples.length));
    if (prisma && parsed.records.length) {
      const rows = parsed.records.map((point) => ({
        cveId: point.cveId,
        score: point.score,
        percentile: point.percentile,
        date: new Date(`${point.date}T00:00:00.000Z`),
        source: EPSS_SOURCE,
      }));
      epssInserted += await insertBatches(prisma, 'epssRecord', rows, EPSS_BATCH);
    }
    console.log(`EPSS slice ${Math.floor(i / EPSS_SLICE) + 1}/${sliceCount} parsed=${epssParsedCount} rejected=${epssRejectedCount} inserted=${epssInserted} elapsed=${((Date.now() - t0) / 1000).toFixed(0)}s`);
  }
  console.log(`EPSS parsed=${epssParsedCount} rejected=${epssRejectedCount} inserted=${epssInserted} checksum=${epssChecksum.slice(0, 16)}...`);
  if (rejectSamples.length) console.log('EPSS_REJECT_SAMPLE', JSON.stringify(rejectSamples));

  if (prisma) {
    await markSynced(prisma, KEV_SOURCE, kevChecksum, kevParsed.records.length, `auto-update load (${kevParsed.records.length} records)`);
    await markSynced(prisma, EPSS_SOURCE, epssChecksum, epssParsedCount, `auto-update load (${epssParsedCount} records)`);
    await prisma.$disconnect().catch(() => undefined);
  }
  console.log('DONE', JSON.stringify({
    kevParsed: kevParsed.records.length, kevRejected: kevParsed.rejected.length, kevInserted,
    epssParsed: epssParsedCount, epssRejected: epssRejectedCount, epssInserted,
  }), `elapsed=${((Date.now() - t0) / 1000).toFixed(0)}s`);
}

main().catch((e) => { console.error('FAILED:', e); process.exit(1); });
