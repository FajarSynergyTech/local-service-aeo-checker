#!/usr/bin/env node
import path from 'node:path';
import process from 'node:process';
import { auditStaticDir } from '../src/index.mjs';

const targetDir = path.resolve(process.argv[2] ?? 'dist');
const report = auditStaticDir(targetDir);
console.log(JSON.stringify({ targetDir, ...report }, null, 2));
if (!report.ok) {
  process.exitCode = 1;
}
