/**
 * Snoopy Analysis Types (framework-agnostic, plain JS).
 *
 * Shared contract for the core engine, the standalone CLI, and the Android
 * bridge. Android Studio adapters should map their native results to these
 * shapes without modifying them.
 */

export const RISK_LEVELS = Object.freeze(['low', 'medium', 'high', 'critical']);

export const VERDICT_BANDS = Object.freeze({
  strong: 'strong_pattern_match',
  moderate: 'moderate_pattern_match',
  none: 'no_strong_pattern_detected'
});

export const RISK_BAND_MAP = Object.freeze({
  strong_pattern_match: 'high',
  moderate_pattern_match: 'medium',
  no_strong_pattern_detected: 'low'
});

/**
 * A single rule/keyword/regex hit that contributed to a scam candidate's score.
 * @typedef {Object} Explanation
 * @property {string} source            One of 'keyword' | 'regex' | 'feature' | 'hard_negative'.
 * @property {string} id                Pattern id / term / feature key.
 * @property {string} label             Human-readable reason in English.
 * @property {string} [language]        Language of the matched term, when known.
 * @property {number} weight            Bounded contribution weight (0..1).
 * @property {number} rawWeight         Unbounded raw contribution before clipping.
 * @property {boolean} [safeException]  True when the hit was suppressed by a safe_exception.
 */

/**
 * A candidate scam ranked by the engine.
 * @typedef {Object} ScamCandidate
 * @property {number} scam_id
 * @property {string} snp_id
 * @property {string} scam_name
 * @property {string} risk_level
 * @property {number} score            Clipped final score 0..1.
 * @property {number} vectorScore      Weighted vector component (0..1).
 * @property {number} ruleScore        Weighted rule component (0..1).
 * @property {number} hardNegativePenalty Penalty applied (0..1).
 * @property {Explanation[]} explanations
 * @property {string[]} matchedSignals  Tactic tags / signals that fired.
 * @property {string} [predicted_stage_name]
 * @property {number} [predicted_stage_no]
 * @property {string} [likely_next_step] Scammer's likely next move.
 * @property {string[]} [recommended_actions]
 * @property {string[]} [reportingChannels]
 * @property {string} [user_warning_text] Non-verdict, localized warning.
 */

/**
 * Full analysis result returned by analyze().
 * @typedef {Object} AnalysisResult
 * @property {string} inputHash         SHA-256 of the normalized input (for cache/telemetry).
 * @property {number} inputLength       Character length of the raw input.
 * @property {string} verdict           Verdict band (strong/moderate/none).
 * @property {'low'|'medium'|'high'|'critical'} riskLevel
 * @property {number} confidence        0..1 overall confidence (not a probability).
 * @property {ScamCandidate[]} candidates Top candidates (usually 1..3).
 * @property {Explanation[]} topExplanations Highest-weight explanations across candidates.
 * @property {string} disclaimer        Always-present non-guarantee disclaimer.
 * @property {string} [model]           Engine/backing identifier, e.g. 'snoopy-lexical-v1'.
 * @property {string} [mode]            'lexical' (no embeddings available) or 'hybrid'.
 * @property {number} [latencyMs]
 * @property {Object} [extractedFeatures] Feature hints for the raw input.
 * @property {string} [languageHint]     Detected/preferred language code when available.
 */

/**
 * Input accepted by analyze().
 * @typedef {Object} AnalyzeInput
 * @property {string} text              Raw message/URL/call text to analyze.
 * @property {'auto'|'en'|'hinglish'|'hi'} [language]
 * @property {string[]} [channels]      Optional channel hints (e.g. ['sms']).
 * @property {boolean} [includeExplanations]  Default true.
 */
