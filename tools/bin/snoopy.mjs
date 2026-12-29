#!/usr/bin/env node
/**
 * Snoopy standalone CLI: `node tools/bin/snoopy.mjs check "<text|url>"` or from stdin.
 *
 * Prints a human-readable verdict with candidates, explanations, and next steps.
 * Exit codes: 0 = no strong pattern, 1 = moderate/strong pattern detected, 2 = usage/error.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createEngine } from '../../core/engine/index.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..', '..');

const USAGE = `
Snoopy CLI — scam pattern checker (standalone)

Usage:
  snoopy check "<text or url>"
  echo "<text>" | snoopy check
  snoopy check --json "<text>"
  snoopy check --topk 5 "<text>"
  snoopy calibrate "<benign text>" [...]

Options:
  --json          Emit machine-readable JSON result
  --topk <n>      Number of candidates (default 3, max 10)
  --help          Show this help

Exit codes:
  0  no strong pattern detected
  1  moderate or strong pattern detected
  2  usage or runtime error
`.trim();

function parseArgs(argv) {
  const opts = { json: false, topK: 3, text: [], command: 'check', benign: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') opts.json = true;
    else if (a === '--topk') opts.topK = Number(argv[++i]) || 3;
    else if (a === '--help' || a === '-h') opts.command = 'help';
    else if (a === 'calibrate') { opts.command = 'calibrate'; opts.benign = argv.slice(i + 1); i = argv.length; }
    else if (a === 'check') opts.command = 'check';
    else opts.text.push(a);
  }
  opts.text = opts.text.join(' ').trim();
  if (opts.topK < 1) opts.topK = 1;
  if (opts.topK > 10) opts.topK = 10;
  return opts;
}

function readStdin() {
  return new Promise((resolve) => {
    if (process.stdin.isTTY) return resolve('');
    let data = '';
    process.stdin.setEncoding('utf8');
    process.stdin.on('data', (c) => (data += c));
    process.stdin.on('end', () => resolve(data));
  });
}

function riskEmoji(level) {
  return { critical: '🔴', high: '🟠', medium: '🟡', low: '🟢' }[level] || '⚪';
}

function renderText(result) {
  const lines = [];
  lines.push('=== Snoopy analysis ===');
  lines.push(`Verdict: ${result.verdict}  (risk: ${riskEmoji(result.riskLevel)} ${result.riskLevel})`);
  lines.push(`Confidence (not a probability): ${result.confidence.toFixed(3)}  |  mode: ${result.mode}  |  engine: ${result.model}`);
  if (result.extractedFeatures) {
    const f = result.extractedFeatures;
    const flags = [];
    if (f.has_url) flags.push('url');
    if (f.has_phone) flags.push('phone');
    if (f.has_upi) flags.push('upi');
    if (f.has_email) flags.push('email');
    if (f.has_amount) flags.push('amount');
    if (f.has_otp) flags.push('otp/pin');
    lines.push(`Features: ${flags.join(', ') || 'none'}`);
  }
  if (result.candidates.length === 0) {
    lines.push('No candidates scored.');
  }
  for (const c of result.candidates) {
    lines.push('');
    lines.push(`#${c.scam_id} ${c.scam_name} [${c.snp_id}] score=${c.score.toFixed(3)} risk=${c.risk_level}`);
    if (c.predicted_stage_name) {
      lines.push(`  Stage: ${c.predicted_stage_no}. ${c.predicted_stage_name}`);
      if (c.likely_next_step) lines.push(`  Likely next step: ${c.likely_next_step}`);
    }
    if (c.explanations?.length) {
      lines.push('  Why:');
      for (const e of c.explanations.slice(0, 6)) {
        lines.push(`   - [${e.source}] ${e.label} (w=${e.weight.toFixed(3)})`);
      }
    }
    if (c.recommended_actions?.length) {
      lines.push('  Do:');
      for (const a of c.recommended_actions.slice(0, 4)) lines.push(`   - ${a}`);
    }
    if (c.reportingChannels?.length) {
      lines.push('  Report:');
      for (const r of c.reportingChannels.slice(0, 3)) lines.push(`   - ${r}`);
    }
  }
  if (result.topExplanations?.length) {
    lines.push('');
    lines.push('Top signals:');
    for (const e of result.topExplanations.slice(0, 8)) {
      lines.push(`  - [${e.source}] ${e.label}`);
    }
  }
  if (result.hygieneTip) lines.push(`\n${result.hygieneTip}`);
  lines.push(`\n${result.disclaimer}`);
  return lines.join('\n');
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.command === 'help' || (!opts.text && process.stdin.isTTY)) {
    console.log(USAGE);
    process.exit(opts.command === 'help' ? 0 : 2);
  }
  try {
    const engine = await createEngine();
    const text = opts.text || (await readStdin());
    if (!text || !text.trim()) {
      console.error('No input provided. Usage: snoopy check "<text>"');
      process.exit(2);
    }
    const result = await engine.analyze({ text }, { topK: opts.topK });
    if (opts.json) {
      process.stdout.write(JSON.stringify(result, null, 2) + '\n');
    } else {
      console.log(renderText(result));
    }
    process.exit(result.verdict === 'no_strong_pattern_detected' ? 0 : 1);
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exit(2);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  main();
}