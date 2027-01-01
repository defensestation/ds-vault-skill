// Offline report check. Only the assessor can establish platform support
// and verify what the referenced tests measured on the supplied build.
import {createHash} from 'node:crypto';
import {createReadStream, readFileSync} from 'node:fs';
import {pathToFileURL} from 'node:url';

function fields(value, names, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).length !== names.length || names.some(k => !Object.hasOwn(value, k))) {
    throw Error('Missing or unexpected fields in ' + label);
  }
}

const features = ['memory', 'dumps', 'hardware'];

export function checkRuntime(targetBytes, report, buildSha256) {
  const target = JSON.parse(targetBytes);
  fields(target, ['platform', 'holdsRoot', ...features], 'target');
  if (typeof target.platform !== 'string' || !target.platform.trim() ||
      ['holdsRoot', ...features].some(k => typeof target[k] !== 'boolean')) {
    throw Error('Invalid platform or unknown capability');
  }
  const expected = {
    isolation: target.holdsRoot ? 'pass' : 'outside',
    lifetime: 'pass',
    constantTime: 'pass',
  };
  for (const k of features) expected[k] = target[k] ? 'pass' : 'unavailable';
  fields(report, ['targetSha256', 'buildSha256', ...Object.keys(expected)], 'report');
  if (report.targetSha256 !== createHash('sha256').update(targetBytes).digest('hex') ||
      report.buildSha256 !== buildSha256) throw Error('Target or build mismatch');
  for (const [k, status] of Object.entries(expected)) {
    fields(report[k], ['status', 'evidence'], k);
    if (report[k].status !== status) throw Error('Unexpected finding for ' + k);
    const ref = report[k].evidence;
    if (typeof ref !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(ref)) {
      throw Error('Missing or invalid evidence ID for ' + k);
    }
  }
}

async function main([target, report, build, ...extra]) {
  if (!build || extra.length) throw Error('Expected target.json report.json build-file');
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(build)) hash.update(chunk);
  checkRuntime(readFileSync(target), JSON.parse(readFileSync(report)), hash.digest('hex'));
  console.log('Runtime report matches target and build. Verify the referenced evidence separately.');
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).catch(error => {
    console.error(error instanceof SyntaxError || error.code ? 'Cannot read runtime inputs' : error.message);
    process.exitCode = 1;
  });
}
