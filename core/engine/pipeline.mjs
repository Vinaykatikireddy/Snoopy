/**
 * Result assembly pipeline: normalizes input, runs the engine, and ensures
 * safe user-facing output (always non-verdict, always actionable, always
 * includes the disclaimer and hygiene fallback).
 */

import { analyze as runLexical, DISCLAIMER, HYGIENE_TIP } from './lexicalEngine.mjs';
import { extractFeatures, normalizeForEmbedding } from '../../tools/normalize.mjs';

const DEFAULT_OPTIONS = Object.freeze({
  topK: 3,
  includeExplanations: true
});

/**
 * Public entry point used by the CLI and the Android bridge.
 *
 * @param {import('./types.mjs').AnalyzeInput} input
 * @param {Object} dataset Unified dataset object.
 * @param {Object} [options]
 * @returns {import('./types.mjs').AnalysisResult}
 */
export async function analyzeSnoopy(input, dataset, options = {}) {
  if (!input || typeof input.text !== 'string') {
    throw new TypeError('analyzeSnoopy: input.text must be a string');
  }
  const opts = { ...DEFAULT_OPTIONS, ...options };

  const result = await runLexical({
    text: input.text,
    dataset,
    options: { topK: opts.topK, scoring: opts.scoring, vectorFn: opts.vectorFn }
  });

  // Always attach a hygiene tip for the 'none' band so users get guidance even when no pattern matched.
  if (result.verdict === 'no_strong_pattern_detected' && !result.hygieneTip) {
    result.hygieneTip = HYGIENE_TIP;
  }
  if (result.verdict !== 'no_strong_pattern_detected') {
    // Ensure the strongest candidate carries actionable next steps.
    const w = result.candidates[0];
    if (w && !w.recommended_actions && w.scam_id != null) {
      const scam = dataset.scams.find((s) => s.scam_id === w.scam_id);
      if (scam) {
        w.recommended_actions = scam.preventive_actions || [];
        w.reportingChannels = scam.reporting || [];
        w.user_warning_text = scam.user_warning_text?.en || '';
      }
    }
  }

  if (opts.includeExplanations === false) {
    for (const c of result.candidates) c.explanations = [];
    result.topExplanations = [];
  }

  // Surface extracted features + normalized input length for telemetry/debug (no PII).
  result.extractedFeatures = extractFeatures(input.text);
  result.normalizedLength = normalizeForEmbedding(input.text).length;
  return result;
}

export { DISCLAIMER, HYGIENE_TIP };