/**
 * Facade for the Snoopy core engine: loads the unified dataset once and exposes
 * analyze() plus explainability/calibration helpers. Platform-agnostic.
 *
 * Usage (standalone/CLI/Android bridge):
 *   import { createEngine } from './core/engine/index.mjs';
 *   const engine = await createEngine();           // loads core/dataset/snoopy_scam_dataset_1_78_unified.json
 *   const result = engine.analyze('Your parcel is held...');
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyzeSnoopy } from './pipeline.mjs';
import { analyze as runLexical } from './lexicalEngine.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const CORE_ENGINE_DIR = __dirname;

export const DEFAULT_DATASET_PATH = path.resolve(
  path.dirname(__dirname),
  'dataset',
  'snoopy_scam_dataset_1_78_unified.json'
);

export class SnoopyEngine {
  /**
   * @param {Object} args
   * @param {string} [args.datasetPath]
   * @param {Object} [args.dataset] Pre-loaded dataset (skips disk read).
   */
  constructor({ datasetPath = DEFAULT_DATASET_PATH, dataset } = {}) {
    this.datasetPath = datasetPath;
    this.dataset = dataset || null;
  }

  async load() {
    if (!this.dataset) {
      const raw = await fs.promises.readFile(this.datasetPath, 'utf8');
      this.dataset = JSON.parse(raw);
    }
    return this;
  }

  async analyze(input, options = {}) {
    if (!this.dataset) {
      throw new Error('SnoopyEngine.analyze: call await load() first or inject a dataset');
    }
    return analyzeSnoopy(input, this.dataset, options);
  }

  /** Analyze a raw string (convenience). */
  async analyzeText(text, options = {}) {
    return this.analyze({ text }, options);
  }

  /** Get a single scam by id. */
  getScam(scam_id) {
    return this.dataset?.scams?.find((s) => s.scam_id === scam_id) || null;
  }

  /** Explainability: top contributing explanations across candidates. */
  explanations(result) {
    return result?.topExplanations || [];
  }

  /** Recalibrate hard-negative penalty weight from a labeled benign set. */
  async calibrateHardNegativeWeight(benignTexts, { baseWeight, threshold } = {}) {
    if (!Array.isArray(benignTexts) || benignTexts.length === 0) {
      throw new Error('calibrateHardNegativeWeight: benignTexts must be a non-empty array');
    }
    const defaults = this.dataset?.metadata?.scoring_defaults || {};
    const w = baseWeight ?? defaults.hn_penalty_weight ?? 0.4;
    const tau = threshold ?? defaults.hn_penalty_threshold ?? 0.74;
    let falseFlagged = 0;
    const scores = [];
    for (const text of benignTexts) {
      const r = await this.analyze({ text });
      const top = r.candidates[0];
      const penalty = top?.hardNegativePenalty || 0;
      scores.push(penalty);
      if (r.verdict === 'strong_pattern_match') falseFlagged++;
    }
    const meanPenalty = scores.reduce((a, b) => a + b, 0) / scores.length;
    // Adjust weight so mean penalty is below the calibration threshold when possible.
    const target = Math.min(tau - 0.02, 0.2);
    const ratio = meanPenalty > 0 ? target / meanPenalty : 1;
    const calibratedWeight = Math.min(1, Math.max(0, w * ratio));
    return {
      calibratedHardNegativeWeight: calibratedWeight,
      baseWeight: w,
      threshold: tau,
      sampleCount: benignTexts.length,
      falseFlagged,
      meanPenalty
    };
  }
}

export async function createEngine(args = {}) {
  const engine = new SnoopyEngine(args);
  await engine.load();
  return engine;
}

export { runLexical };
export default createEngine;