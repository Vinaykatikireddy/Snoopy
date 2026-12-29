/**
 * Snoopy Lexical Analysis Engine (zero-dependency, platform-agnostic).
 *
 * Provides a deterministic fallback scorer that mirrors the documented hybrid
 * formula so the product works without model downloads and CI can run offline:
 *
 *   score = clip(w_vec * S_vec + w_rule * S_rule - P_hn, 0, 1)
 *
 * With no embedding vectors, S_vec is approximated by a bounded lexical
 * overlap (token n-gram Jaccard against weighted keywords / stage anchors).
 * w_vec and w_rule are normalized so the final score stays comparable to the
 * hybrid path. When embedding vectors ARE supplied (hybrid mode), S_vec is the
 * supplied cosine similarity and w_vec/w_rule come from metadata.scoring_defaults.
 *
 * Safety guarantees:
 *  - Never fetches URLs, never executes code, never reads network in core.
 *  - Never returns a hard "safe" claim; band 'none' yields a safety-hygiene tip.
 *  - Suppresses regex hits that match a safe_exception (e.g. official .gov.in).
 */

import {
  extractFeatures,
  normalizeForEmbedding,
  refangForMatching
} from '../../tools/normalize.mjs';
import { RISK_BAND_MAP, VERDICT_BANDS } from './types.mjs';

export const ENGINE_ID = 'snoopy-lexical-v1';

const DEFAULT_SCORING = Object.freeze({
  vector_weight: 0.8,
  rule_weight: 0.2,
  hn_penalty_weight: 0.4,
  hn_penalty_threshold: 0.74,
  strong_match_threshold: 0.78,
  moderate_match_threshold: 0.58
});

const DISCLAIMER =
  'Snoopy identifies scam patterns and cannot guarantee that any message, link, or website is safe or fraudulent. ' +
  'Verify through official channels before sharing information or sending money.';

const HYGIENE_TIP =
  'No strong scam pattern was detected from the provided text. This is not a guarantee of safety: ' +
  'never enter OTPs/PINs, do not install apps from unsolicited links, and verify requests through official channels.';

function clip01(n) {
  if (!Number.isFinite(n)) return 0;
  return Math.min(1, Math.max(0, n));
}

function sha256(input) {
  // Small deterministic non-cryptographic hash is sufficient for cache keys;
  // use WebCrypto-free FNV-1a 32-bit to stay dependency-free in all runtimes.
  let h = 0x811c9dc5;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0).toString(16).padStart(8, '0');
}

/** Tokenize multilingual text into lowercase word tokens (keeps Devanagari & Hinglish). */
function tokenize(text) {
  return normalizeForEmbedding(text)
    .toLowerCase()
    .match(/[\p{L}\p{N}]+/gu) || [];
}

function shingles(tokens, n = 2) {
  if (tokens.length < n) return new Set(tokens);
  const set = new Set();
  for (let i = 0; i <= tokens.length - n; i++) set.add(tokens.slice(i, i + n).join(' '));
  return set;
}

function jaccard(a, b) {
  if (a.size === 0 && b.size === 0) return 0;
  let inter = 0;
  for (const t of a) if (b.has(t)) inter++;
  const union = a.size + b.size - inter;
  return union === 0 ? 0 : inter / union;
}

/** Weighted keyword hit set for a scam against the input. */
function keywordHits(scam, lowerText) {
  const hits = [];
  for (const wk of scam.weighted_keywords || []) {
    const term = (wk.term || '').toLowerCase();
    if (!term) continue;
    if (lowerText.includes(term)) {
      hits.push({ term: wk.term, weight: wk.weight ?? 0.5, language: wk.lang });
    }
  }
  // Substring/alias boost: short product/brand tokens (e.g. "anydesk",
  // "teamviewer", "quicksupport") often appear embedded in longer phrases.
  // Boost a hit if a distinctive token of the term appears as a word.
  if (hits.length === 0) {
    for (const wk of scam.weighted_keywords || []) {
      const term = (wk.term || '').toLowerCase();
      if (!term || term.length < 4) continue;
      const tokens = term.split(/\s+/).filter((t) => t.length >= 4 && !/^[\d\W]+$/.test(t));
      const distinctive = tokens.find((t) => !/^(the|your|our|and|for|with|from|this|that)$/.test(t));
      if (distinctive && new RegExp(`\\b${distinctive.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'i').test(lowerText)) {
        hits.push({ term: wk.term, weight: Math.min(0.6, (wk.weight ?? 0.5) * 0.6), language: wk.lang, alias: true });
      }
    }
  }
  return hits;
}

/** Regex hits for a scam that are not suppressed by safe_exceptions. */
function regexHits(scam, regexPatterns, refanged, rawText) {
  const hits = [];
  const applicable = (regexPatterns || []).filter((rx) =>
    (rx.applies_to_scam_ids || []).includes(scam.scam_id)
  );
  for (const rx of applicable) {
    const suppressed = (rx.safe_exceptions || []).some((se) => {
      try {
        const re = new RegExp(se, 'i');
        return re.test(rawText) || re.test(refanged);
      } catch {
        return false;
      }
    });
    if (suppressed) continue;
    let re;
    try {
      re = new RegExp(rx.pattern, rx.flags || 'i');
    } catch {
      continue;
    }
    if (re.test(refanged) || re.test(rawText)) {
      hits.push({ patternId: rx.pattern_id, name: rx.name, weight: rx.weight ?? 0.1 });
    }
  }
  return hits;
}

function featureHits(scamFeatures, inputFeatures) {
  // High-signal feature combinations: OTP + payment request is a strong cue.
  const hits = [];
  const hasOtp = inputFeatures.has_otp;
  const hasAmount = inputFeatures.has_amount;
  const hasUpi = inputFeatures.has_upi;
  const hasUrl = inputFeatures.has_url;
  if (hasOtp) hits.push({ id: 'otp_requested', weight: 0.6, label: 'Requests an OTP/PIN or verification code' });
  if (hasUrl) hits.push({ id: 'url_present', weight: 0.25, label: 'Contains a link' });
  if (hasUpi) hits.push({ id: 'upi_present', weight: 0.25, label: 'Contains a UPI ID/payment request' });
  if (hasAmount) hits.push({ id: 'amount_mentioned', weight: 0.15, label: 'Mentions a monetary amount' });
  return hits.filter((h) => !scamFeatures || scamFeatures.has(h.id));
}

/**
 * Compute lexical vector component by comparing input shingles to the scam's
 * weighted keyword shingles and stage-anchor text.
 */
function lexicalVectorScore(scam, inputShingles, lowerText) {
  const corpusShingles = new Set();
  const terms = (scam.weighted_keywords || []).map((w) => (w.term || '').toLowerCase()).filter(Boolean);
  for (const t of terms) {
    for (const s of shingles(tokenize(t), 1)) corpusShingles.add(s);
  }
  for (const sf of scam.stage_flow || []) {
    const text = `${sf.stage_name || ''} ${sf.scammer_action || ''} ${sf.example_phrase || ''}`;
    for (const s of shingles(tokenize(text), 2)) corpusShingles.add(s);
  }
  // Add stage unigrams so short/schematic inputs (many synthetic samples contain
  // placeholders like <URL>/<AMOUNT>) can still localize to the right stage.
  for (const sf of scam.stage_flow || []) {
    const text = `${sf.stage_name || ''} ${sf.scammer_action || ''} ${sf.example_phrase || ''}`;
    for (const s of shingles(tokenize(text), 1)) corpusShingles.add(s);
  }
  if (corpusShingles.size === 0) return 0;
  // Dice coefficient over the full corpus is more stable than Jaccard when the
  // corpus is large and the input is short.
  const overlap = diceCoefficient(inputShingles, corpusShingles);
  // Blend unigram term hits (stronger, more precise) with bigram overlap.
  const termHitRatio = terms.length
    ? Math.min(1, terms.filter((t) => lowerText.includes(t)).length / Math.min(terms.length, 8))
    : 0;
  const uniInput = shingles(tokenize(lowerText), 1);
  const uniCorpus = new Set();
  for (const t of terms) for (const u of shingles(tokenize(t), 1)) uniCorpus.add(u);
  for (const sf of scam.stage_flow || []) {
    const ut = tokenize(`${sf.stage_name || ''} ${sf.scammer_action || ''} ${sf.example_phrase || ''}`);
    for (const u of shingles(ut, 1)) uniCorpus.add(u);
  }
  const uniOverlapVal = uniInput.size && uniCorpus.size
    ? (() => { let i = 0; for (const u of uniInput) if (uniCorpus.has(u)) i++; return i / Math.max(uniInput.size, 1); })()
    : 0;
  return clip01(0.45 * overlap + 0.25 * termHitRatio + 0.30 * uniOverlapVal);
}

/**
 * Broad signal priors that help lexical mode rank the right archetype even when
 * the exact keyword is not present (e.g. placeholder-heavy synthetic text).
 * Returns a bounded additive bonus in [0, 0.12].
 */
function signalPrior(scam, inputFeatures, lowerText) {
  let bonus = 0;
  const tags = new Set(scam.tactic_tags || []);
  const cues = (scam.samples || []).flatMap((s) => s.signals || []);
  const all = new Set([...tags, ...cues]);
  const has = (...needles) => needles.some((n) => lowerText.includes(n));

  if (inputFeatures.has_otp && (all.has('otp_theft') || all.has('otp_request') || all.has('credential_harvest'))) bonus += 0.06;
  if (inputFeatures.has_upi && (all.has('payment_inversion') || all.has('qr_payment_trap') || all.has('upi_payment'))) bonus += 0.06;
  if (inputFeatures.has_url && (all.has('suspicious_link') || all.has('phishing') || all.has('malicious_apk'))) bonus += 0.05;
  if (inputFeatures.has_amount && (all.has('manufactured_urgency') || all.has('advance_fee'))) bonus += 0.03;
  if (has('share the otp', 'otp daal', 'otp bata', 'otp karo', 'verification code') && all.has('otp_theft')) bonus += 0.05;
  if (has('collect', 'qr') && all.has('qr_payment_trap', 'payment_inversion')) bonus += 0.04;
  if (has('apk', 'install', 'screen share', 'anydesk', 'teamviewer') && all.has('remote_access_abuse', 'malicious_apk')) bonus += 0.04;
  if (has('urgent', 'immediately', 'within 15 min', 'before 6 pm', 'today') && all.has('manufactured_urgency', 'fear_of_loss')) bonus += 0.02;
  return Math.min(0.12, bonus);
}

function unigramOverlap(inputShingles, corpusShingles) {
  const uni = (s) => new Set([...s].filter((x) => !x.includes(' ')));
  const a = uni(inputShingles);
  const b = uni(corpusShingles);
  if (!a.size || !b.size) return 0;
  let inter = 0;
  for (const t of a) if (b.has(t)) inter++;
  return inter / Math.max(a.size, b.size);
}

function cosineSimilarity(a, b) {
  if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length || a.length === 0) return 0;
  let dot = 0, na = 0, nb = 0;
  for (let i = 0; i < a.length; i++) {
    dot += a[i] * b[i];
    na += a[i] * a[i];
    nb += b[i] * b[i];
  }
  const denom = Math.sqrt(na) * Math.sqrt(nb);
  return denom === 0 ? 0 : dot / denom;
}

function diceCoefficient(a, b) {
  if (!a.size || !b.size) return 0;
  let inter = 0;
  for (const t of a) if (b.has(t)) inter++;
  const denom = a.size + b.size;
  return denom === 0 ? 0 : (2 * inter) / denom;
}

/**
 * Analyze text against the unified dataset.
 *
 * @param {Object} args
 * @param {string} args.text Raw input.
 * @param {Object} args.dataset Unified dataset object (must contain scams, hard_negatives, regex_patterns, metadata).
 * @param {Object} [args.options]
 * @param {number} [args.options.topK] Candidates to return (default 3).
 * @param {Object} [args.options.scoring] Override scoring defaults.
 * @param {Array<Object>} [args.options.negativeVectors] Optional hard-negative vectors for hybrid mode; unused in lexical mode.
 * @param {(text: string) => Promise<number[]>|number[]} [args.options.vectorFn]
 *   Optional embedding function. When provided and returning a vector, S_vec is set to a
 *   bounded cosine against the top scam profile centroid (requires dataset scam vectors).
 * @returns {import('./types.mjs').AnalysisResult}
 */
export async function analyze({ text, dataset, options = {} }) {
  if (typeof text !== 'string' || text.trim().length === 0) {
    throw new Error('analyze: text must be a non-empty string');
  }
  if (!dataset || !Array.isArray(dataset.scams)) {
    throw new Error('analyze: dataset must include a scams array');
  }

  const topK = Math.max(1, Math.min(10, options.topK ?? 3));
  const scoring = { ...DEFAULT_SCORING, ...(dataset.metadata?.scoring_defaults || {}), ...(options.scoring || {}) };

  const rawLength = text.length;
  const normalized = normalizeForEmbedding(text);
  const refanged = refangForMatching(text);
  const lower = refanged.toLowerCase();
  const inputTokens = tokenize(text);
  const inputShingles = shingles(inputTokens, 2);
  const inputFeatures = extractFeatures(text);

  // Optional hybrid mode: if a vectorFn is supplied, compute one query vector and
  // use it as S_vec against per-scam profile vectors if present in dataset.scams[].vector.
  let queryVector = null;
  if (typeof options.vectorFn === 'function') {
    const v = options.vectorFn(text);
    queryVector = v && typeof v.then === 'function' ? await v : v;
  }
  const scamVectors = Array.isArray(dataset.scams?.[0]?.vector) ? dataset.scams : null;

  const hardNegatives = dataset.hard_negatives || [];
  const regexPatterns = dataset.regex_patterns || [];

  // Precompute hard-negative lexical similarity for penalty calibration.
  const hnSimilarities = hardNegatives.map((hn) => {
    const hnShingles = shingles(tokenize(hn.normalized_text || hn.text), 2);
    return { hn, score: jaccard(inputShingles, hnShingles) };
  });
  const maxHnSimilarity = hnSimilarities.reduce((m, x) => Math.max(m, x.score), 0);

  const candidates = dataset.scams.map((scam) => {
    const kw = keywordHits(scam, lower);
    const ruleFromKw = kw.reduce((acc, h) => acc + h.weight * 0.35, 0);
    const rx = regexHits(scam, regexPatterns, refanged, text);
    const ruleFromRx = rx.reduce((acc, h) => acc + h.weight, 0);
    const ruleScore = clip01(ruleFromKw + ruleFromRx);

    const vecScore = lexicalVectorScore(scam, inputShingles, lower);
    let effectiveVec = vecScore;
    let mode = 'lexical';
    if (queryVector && Array.isArray(scam.vector) && scam.vector.length === queryVector.length) {
      effectiveVec = cosineSimilarity(queryVector, scam.vector);
      mode = 'hybrid';
    }

    // Bounded signal prior: helps rank the correct archetype for synthetic,
    // placeholder-heavy text where exact keyword overlap is sparse.
    const prior = signalPrior(scam, inputFeatures, lower);
    const boostedVec = clip01(effectiveVec + prior);

    // Hard-negative penalty: penalize candidates whose profile is close to a benign lookalike.
    // In lexical mode we use a small, bounded penalty so benign alerts are not over-flagged.
    const nearBenign = hnSimilarities.filter((x) =>
      (x.hn.resembles_scam_ids || []).includes(scam.scam_id)
    );
    const nearestBenign = nearBenign.reduce((m, x) => Math.max(m, x.score), 0);
    const penalty = clip01(
      scoring.hn_penalty_weight * Math.max(0, nearestBenign - scoring.hn_penalty_threshold)
    ) * 0.5;

    const weightedVec = scoring.vector_weight;
    const weightedRule = scoring.rule_weight;
    const sum = weightedVec + weightedRule || 1;
    // Normalize weights so the formula reproduces the documented balance.
    const finalScore = clip01(
      (weightedVec * boostedVec + weightedRule * ruleScore) / sum - penalty
    );

    const explanations = [
      ...kw.slice(0, 5).map((h) => ({
        source: 'keyword',
        id: h.term,
        label: `Matched scam keyword/phrase: "${h.term}"`,
        language: h.language,
        weight: h.weight * 0.35,
        rawWeight: h.weight * 0.35
      })),
      ...rx.slice(0, 5).map((h) => ({
        source: 'regex',
        id: h.patternId,
        label: `Matched rule: ${h.name || h.patternId}`,
        weight: h.weight,
        rawWeight: h.weight
      })),
      ...featureHits(scam, inputFeatures).slice(0, 5).map((h) => ({
        source: 'feature',
        id: h.id,
        label: h.label,
        weight: h.weight,
        rawWeight: h.weight
      }))
    ];

    const matchedSignals = [
      ...new Set([
        ...kw.map((h) => h.term),
        ...rx.map((h) => h.name || h.patternId),
        ...featureHits(scam, inputFeatures).map((h) => h.id)
      ])
    ];

    const predictedStage = predictStage(scam, lower, inputFeatures);

    return {
      scam_id: scam.scam_id,
      snp_id: scam.snp_id,
      scam_name: scam.scam_name,
      risk_level: scam.risk_level,
      score: finalScore, signalPrior: prior,
      vectorScore: clip01(weightedVec * vecScore / sum),
      ruleScore: clip01(weightedRule * ruleScore / sum),
      hardNegativePenalty: penalty,
      explanations,
      matchedSignals,
      predicted_stage_no: predictedStage?.stage_no,
      predicted_stage_name: predictedStage?.stage_name,
      likely_next_step: predictedStage?.likely_next_step,
      recommended_actions: scam.preventive_actions || [],
      reportingChannels: scam.reporting || [],
      user_warning_text: scam.user_warning_text?.en || ''
    };
  });

  candidates.sort((a, b) => b.score - a.score);
  const top = candidates.slice(0, topK);

  const winner = top[0];
  const verdict =
    winner.score >= scoring.strong_match_threshold
      ? VERDICT_BANDS.strong
      : winner.score >= scoring.moderate_match_threshold
        ? VERDICT_BANDS.moderate
        : VERDICT_BANDS.none;

  const riskLevel =
    verdict === VERDICT_BANDS.none
      ? 'low'
      : winner.risk_level === 'critical'
        ? 'critical'
        : verdict === VERDICT_BANDS.strong
          ? 'high'
          : 'medium';

  const allExplanations = top.flatMap((c) => c.explanations);
  allExplanations.sort((a, b) => b.weight - a.weight);
  const topExplanations = allExplanations.slice(0, 8);

  const confidence = clip01(winner.score * (1 - 0.25 * Math.max(0, maxHnSimilarity - scoring.hn_penalty_threshold)));

  return {
    inputHash: sha256(normalized || text.toLowerCase()),
    inputLength: rawLength,
    verdict,
    riskLevel,
    confidence,
    candidates: top,
    topExplanations,
    disclaimer: DISCLAIMER,
    model: ENGINE_ID,
    mode,
    extractedFeatures: inputFeatures,
    ...(winner && verdict !== VERDICT_BANDS.none
      ? {
          recommendedActions: winner.recommended_actions,
          reportingChannels: winner.reportingChannels,
          userWarningText: winner.user_warning_text
        }
      : { hygieneTip: HYGIENE_TIP })
  };
}

/**
 * Heuristically localize the stage of the input within a scam's stage_flow.
 * Prefers explicit post-action cues, then keyword overlap with stage text.
 */
function predictStage(scam, lowerText, inputFeatures) {
  const flow = scam.stage_flow || [];
  if (flow.length === 0) return null;

  const postActionCues = /\b(paid|transferred|sent|shared|shared otp|clicked|installed|approved|utransferred|ha chaala|transfer ho gaya|paise bhej diye)\b/i;
  if (postActionCues.test(lowerText)) {
    const last = flow[flow.length - 1];
    return {
      stage_no: last.stage_no,
      stage_name: last.stage_name,
      likely_next_step: flow[flow.length]?.likely_next_step || last.likely_next_step || 'Complete the current step and watch for follow-up requests.'
    };
  }

  let best = null;
  let bestScore = 0;
  for (const sf of flow) {
    const stageText = `${sf.stage_name || ''} ${sf.scammer_action || ''} ${sf.example_phrase || ''}`.toLowerCase();
    const stageShingles = shingles(tokenize(stageText), 2);
    const overlap = jaccard(shingles(tokenize(lowerText), 2), stageShingles);
    const termHits = (sf.observable_cues || []).filter((c) => {
      const cueTokens = tokenize(c);
      return cueTokens.some((t) => t.length > 3 && lowerText.includes(t));
    }).length;
    const score = overlap + Math.min(0.3, termHits * 0.1);
    if (score > bestScore) {
      bestScore = score;
      best = sf;
    }
  }
  if (best && bestScore > 0.12) {
    // best.stage_no is 1-based; the NEXT stage is index best.stage_no (0-based).
    const next = flow[best.stage_no] || flow[flow.length - 1];
    return {
      stage_no: best.stage_no,
      stage_name: best.stage_name,
      likely_next_step: next.likely_next_step || 'Await the next message and avoid sending money or credentials.'
    };
  }
  // Default: first stage with a generic next step.
  const first = flow[0];
  return {
    stage_no: first.stage_no,
    stage_name: first.stage_name,
    likely_next_step: first.likely_next_step || 'Do not respond; verify through official channels.'
  };
}

export { RISK_BAND_MAP, DISCLAIMER, HYGIENE_TIP };