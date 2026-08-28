'use strict';
const crypto = require('crypto');

// ---------- CRC32C (Castagnoli) ----------
const CRC32C_TABLE = (() => {
  const POLY = 0x82f63b78; // reversed polynomial
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) ? (POLY ^ (c >>> 1)) : (c >>> 1);
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32c(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc = CRC32C_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  crc = (crc ^ 0xffffffff) >>> 0;
  return crc.toString(16).padStart(8, '0');
}

// ---------- Timestamp handling ----------
const TS_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d{1,3})?(Z|[+-]\d{2}:\d{2})$/;

function isLeap(y) {
  return (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
}
function daysInMonth(y, m) {
  const d = [31, isLeap(y) ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  return d[m - 1];
}

// Returns { valid, utcMillis } - utcMillis is ms since epoch (can be negative), no leap-second support
function parseTimestamp(str) {
  if (typeof str !== 'string') return { valid: false };
  const m = TS_RE.exec(str);
  if (!m) return { valid: false };
  const [, yy, mo, dd, hh, mi, ss, frac, off] = m;
  const year = Number(yy), month = Number(mo), day = Number(dd);
  const hour = Number(hh), minute = Number(mi), second = Number(ss);
  if (month < 1 || month > 12) return { valid: false };
  if (day < 1 || day > daysInMonth(year, month)) return { valid: false };
  if (hour > 23 || minute > 59 || second > 59) return { valid: false };

  let ms = 0;
  if (frac) {
    const digits = frac.slice(1).padEnd(3, '0');
    ms = Number(digits);
  }

  let offsetMinutes = 0;
  if (off !== 'Z') {
    const sign = off[0] === '-' ? -1 : 1;
    const oh = Number(off.slice(1, 3));
    const om = Number(off.slice(4, 6));
    if (oh > 14 || om > 59) return { valid: false };
    if (oh === 14 && om !== 0) return { valid: false };
    offsetMinutes = sign * (oh * 60 + om);
  }

  // Build UTC millis manually (avoids JS Date's auto-rollover hiding invalid dates,
  // which we've already rejected above via daysInMonth/hour/minute/second checks)
  const utcBase = Date.UTC(year, month - 1, day, hour, minute, second, ms);
  const utcMillis = utcBase - offsetMinutes * 60000;
  return { valid: true, utcMillis };
}

function formatUtc(utcMillis) {
  const d = new Date(utcMillis);
  const pad = (n, len = 2) => String(n).padStart(len, '0');
  return (
    d.getUTCFullYear().toString().padStart(4, '0') + '-' +
    pad(d.getUTCMonth() + 1) + '-' +
    pad(d.getUTCDate()) + 'T' +
    pad(d.getUTCHours()) + ':' +
    pad(d.getUTCMinutes()) + ':' +
    pad(d.getUTCSeconds()) + '.' +
    pad(d.getUTCMilliseconds(), 3) + 'Z'
  );
}

// ---------- Canonicalization ----------
function canon(str) {
  return str
    .normalize('NFKC')
    .toLowerCase()
    .replace(/\p{White_Space}+/gu, ' ')
    .trim();
}

function wordSet(str) {
  const words = str.toLowerCase().match(/[\p{L}\p{N}]+/gu) || [];
  return new Set(words);
}

function jaccard(a, b) {
  if (a.size === 0 && b.size === 0) return 1;
  let inter = 0;
  for (const w of a) if (b.has(w)) inter++;
  const union = a.size + b.size - inter;
  return union === 0 ? 1 : inter / union;
}

// ---------- Sorting helpers (UTF-8 byte order) ----------
function utf8Bytes(str) {
  return Buffer.from(str, 'utf8');
}
function cmpBytes(a, b) {
  const ba = utf8Bytes(a), bb = utf8Bytes(b);
  const len = Math.min(ba.length, bb.length);
  for (let i = 0; i < len; i++) {
    if (ba[i] !== bb[i]) return ba[i] - bb[i];
  }
  return ba.length - bb.length;
}

function compactJson(obj) {
  return JSON.stringify(obj);
}

function sortWithTieBreak(arr, keyFn) {
  return arr.slice().sort((x, y) => {
    const c = cmpBytes(keyFn(x), keyFn(y));
    if (c !== 0) return c;
    return cmpBytes(compactJson(x), compactJson(y));
  });
}

function sortDedupCodes(codes) {
  const uniq = Array.from(new Set(codes));
  uniq.sort(cmpBytes);
  return uniq;
}

// ---------- Row shape validation ----------
const ROW_KEYS = ['id', 'entity', 'eventTime', 'revision', 'text'];
function validRowShape(row) {
  if (typeof row !== 'object' || row === null || Array.isArray(row)) return false;
  const keys = Object.keys(row);
  if (keys.length !== 5) return false;
  for (const k of ROW_KEYS) if (!keys.includes(k)) return false;
  if (typeof row.id !== 'string') return false;
  if (typeof row.entity !== 'string') return false;
  if (typeof row.text !== 'string') return false;
  if (typeof row.eventTime !== 'string' || !parseTimestamp(row.eventTime).valid) return false;
  if (typeof row.revision !== 'number') return false;
  if (!Number.isSafeInteger(row.revision) || row.revision < 0) return false;
  return true;
}

// ---------- Main entry point ----------
function buildCorpus(body) {
  if (typeof body !== 'object' || body === null) return { httpError: true };
  if (typeof body.policy !== 'object' || body.policy === null || Array.isArray(body.policy)) {
    return { httpError: true };
  }
  if (!Array.isArray(body.objects)) return { httpError: true };

  const policy = body.policy;
  const rejectedObjects = [];
  const rejectedRows = [];
  const lineage = [];

  // Accumulated rows ready for the pipeline: {id, entity, eventTime(norm ms), text, revision}
  const acceptedRows = [];

  const URI_RE = /^gs:\/\/[^/]+\/.+$/;

  for (const obj of body.objects) {
    const codes = [];
    const suppliedUri = obj && typeof obj === 'object' ? obj.uri : undefined;
    const uriForOutput = typeof suppliedUri === 'string' ? suppliedUri : null;

    if (typeof suppliedUri !== 'string' || !URI_RE.test(suppliedUri)) {
      codes.push('URI_INVALID');
    }

    const gen = obj ? obj.generation : undefined;
    const fetchedGen = obj ? obj.fetchedGeneration : undefined;
    const genValid = typeof gen === 'string' && /^\d+$/.test(gen);
    const fetchedGenValid = typeof fetchedGen === 'string' && /^\d+$/.test(fetchedGen);
    if (!genValid || !fetchedGenValid) {
      codes.push('GENERATION_INVALID');
    }
    if (genValid && fetchedGenValid && gen !== fetchedGen) {
      codes.push('GENERATION_MISMATCH');
    } else if ((typeof gen === 'string') && (typeof fetchedGen === 'string') && gen !== fetchedGen) {
      // both present as strings (even if not valid decimals) but unequal
      codes.push('GENERATION_MISMATCH');
    }

    const crc = obj ? obj.crc32c : undefined;
    const crcValid = typeof crc === 'string' && /^[0-9a-f]{8}$/.test(crc);
    if (!crcValid) codes.push('CRC32C_INVALID');

    const content = obj ? obj.content : undefined;
    const contentIsString = typeof content === 'string';

    if (crcValid && contentIsString) {
      const actual = crc32c(Buffer.from(content, 'utf8'));
      if (actual !== crc) codes.push('CRC32C_MISMATCH');
    }

    const schemaId = obj ? obj.schemaId : undefined;

    let parsedRows = null; // null = not attempted / failed
    if (!contentIsString) {
      codes.push('SCHEMA_INVALID');
    } else {
      if (schemaId !== 'training-v1') codes.push('SCHEMA_INVALID');

      const lines = content.split('\n').filter(l => l.trim().length > 0);
      if (lines.length === 0) {
        codes.push('SCHEMA_INVALID');
      } else {
        let parseFailed = false;
        const rows = [];
        for (const line of lines) {
          let row;
          try {
            row = JSON.parse(line);
          } catch (e) {
            parseFailed = true;
            break;
          }
          rows.push(row);
        }
        if (parseFailed) {
          codes.push('JSONL_INVALID');
        } else {
          let shapeOk = true;
          for (const row of rows) {
            if (!validRowShape(row)) { shapeOk = false; break; }
          }
          if (!shapeOk) {
            codes.push('SCHEMA_INVALID');
          } else {
            parsedRows = rows;
          }
        }
      }
    }

    const finalCodes = sortDedupCodes(codes);

    if (finalCodes.length > 0) {
      rejectedObjects.push({ uri: uriForOutput, reasonCodes: finalCodes });
      continue;
    }

    // Object fully accepted
    lineage.push({ uri: suppliedUri, generation: gen, crc32c: crc, schemaId });
    for (const row of parsedRows) {
      const normEntity = canon(row.entity);
      const normText = canon(row.text);
      const ts = parseTimestamp(row.eventTime);
      acceptedRows.push({
        id: row.id,
        entity: normEntity,
        eventTimeMs: ts.utcMillis,
        eventTime: formatUtc(ts.utcMillis),
        revision: row.revision,
        text: normText,
      });
    }
  }

  // ---- Deduplication (rule 3) ----
  const groups = new Map();
  for (const r of acceptedRows) {
    const key = JSON.stringify([r.entity, r.eventTime, r.text]);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(r);
  }

  const survivorsAfterDedup = [];
  for (const [, group] of groups) {
    if (group.length === 1) {
      survivorsAfterDedup.push(group[0]);
      continue;
    }
    let winner = group[0];
    for (const r of group.slice(1)) {
      if (r.revision > winner.revision) {
        winner = r;
      } else if (r.revision === winner.revision) {
        if (cmpBytes(r.id, winner.id) < 0) winner = r;
      }
    }
    for (const r of group) {
      if (r !== winner) {
        rejectedRows.push({ id: r.id, reasonCodes: ['DUPLICATE'] });
      }
    }
    survivorsAfterDedup.push(winner);
  }

  // ---- Policy validation (rule 4) ----
  const minParsed = parseTimestamp(policy && policy.minTime);
  const maxParsed = parseTimestamp(policy && policy.maxTime);
  const thresholdOk =
    typeof policy.contaminationThreshold === 'number' &&
    Number.isFinite(policy.contaminationThreshold) &&
    policy.contaminationThreshold >= 0 &&
    policy.contaminationThreshold <= 1;
  const policyValid = minParsed.valid && maxParsed.valid && thresholdOk;

  let survivorsAfterPolicy = [];
  if (!policyValid) {
    for (const r of survivorsAfterDedup) {
      rejectedRows.push({ id: r.id, reasonCodes: ['POLICY_INVALID'] });
    }
  } else {
    for (const r of survivorsAfterDedup) {
      if (r.eventTimeMs < minParsed.utcMillis || r.eventTimeMs > maxParsed.utcMillis) {
        rejectedRows.push({ id: r.id, reasonCodes: ['OUT_OF_WINDOW'] });
      } else {
        survivorsAfterPolicy.push(r);
      }
    }
  }

  // ---- Split assignment (rule 5) ----
  const buckets = { train: [], validation: [], test: [] };
  for (const r of survivorsAfterPolicy) {
    const digest = crypto.createHash('sha256').update(Buffer.from(r.entity, 'utf8')).digest();
    const b = digest[0] % 10;
    if (b <= 5) buckets.train.push(r);
    else if (b <= 7) buckets.validation.push(r);
    else buckets.test.push(r);
  }

  // ---- Contamination check (rule 6) ----
  const trainWordSets = buckets.train.map(r => ({ r, ws: wordSet(r.text) }));
  const finalTrain = buckets.train; // train rows are never rejected by contamination
  const finalValidation = [];
  const finalTest = [];

  const threshold = policy.contaminationThreshold;
  for (const [splitRows, out] of [[buckets.validation, finalValidation], [buckets.test, finalTest]]) {
    for (const r of splitRows) {
      const ws = wordSet(r.text);
      let contaminated = false;
      if (policyValid) {
        for (const t of trainWordSets) {
          if (jaccard(ws, t.ws) >= threshold) { contaminated = true; break; }
        }
      }
      if (contaminated) {
        rejectedRows.push({ id: r.id, reasonCodes: ['TRAIN_CONTAMINATION'] });
      } else {
        out.push(r);
      }
    }
  }

  // ---- Serialize splits (rule 7) ----
  function toRowJson(r) {
    return { id: r.id, entity: r.entity, eventTime: r.eventTime, revision: r.revision, text: r.text };
  }

  function finalizeSplit(rows) {
    const sorted = sortWithTieBreak(rows, r => r.id);
    const rowObjs = sorted.map(toRowJson);
    const lines = rowObjs.map(o => JSON.stringify(o) + '\n').join('');
    const digest = crypto.createHash('sha256').update(Buffer.from(lines, 'utf8')).digest('hex');
    return { rowObjs, digest };
  }

  const trainOut = finalizeSplit(finalTrain);
  const validationOut = finalizeSplit(finalValidation);
  const testOut = finalizeSplit(finalTest);

  // ---- Merge/dedup rejectedRows codes per id (a row could theoretically only get one code
  // in this pipeline since it exits at first rejection, but merge defensively just in case) ----
  const rejByRowId = new Map();
  for (const rr of rejectedRows) {
    if (!rejByRowId.has(rr.id)) rejByRowId.set(rr.id, []);
    rejByRowId.get(rr.id).push(...rr.reasonCodes);
  }
  const mergedRejectedRows = Array.from(rejByRowId.entries()).map(([id, codes]) => ({
    id,
    reasonCodes: sortDedupCodes(codes),
  }));

  const response = {
    splits: {
      train: trainOut.rowObjs,
      validation: validationOut.rowObjs,
      test: testOut.rowObjs,
    },
    rejectedObjects: sortWithTieBreak(rejectedObjects, o => o.uri === null ? '' : o.uri),
    rejectedRows: sortWithTieBreak(mergedRejectedRows, r => r.id),
    digests: {
      train: trainOut.digest,
      validation: validationOut.digest,
      test: testOut.digest,
    },
    lineage: sortWithTieBreak(lineage, l => l.uri),
  };

  return { httpError: false, response };
}

module.exports = { buildCorpus, crc32c, parseTimestamp, formatUtc, canon };
