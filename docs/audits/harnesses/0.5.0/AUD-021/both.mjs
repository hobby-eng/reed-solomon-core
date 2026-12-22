import fs from 'node:fs';
const { instance } = await WebAssembly.instantiate(fs.readFileSync(process.argv[2]), {});
const e = instance.exports; const h = x => BigInt.asUintN(64, x).toString(16).padStart(16, '0');
console.log('sizes', String(e.probe_sizes()), 'hash', h(e.probe_run(60000)));
