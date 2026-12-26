// The comparisons and the hostile piles of the library in WebAssembly, for a machine of 32 bits.
import { readFileSync } from "node:fs";
const module = new WebAssembly.Module(readFileSync(process.argv[2]));
const names = ["points", "decode", "cyclic", "degrees", "secrecy", "report", "groups", "edges"];
for (const [which, name] of names.entries()) {
  const { brute } = new WebAssembly.Instance(module, {}).exports;
  if (brute(which, 3) !== 0) throw new Error(`${name} said nothing`);
  console.log(`${name} ran to its end`);
}
const { piles } = new WebAssembly.Instance(module, {}).exports;
const [rounds, seed] = process.argv.slice(3);
const hash = BigInt.asUintN(64, piles(Number(rounds), BigInt(seed)));
console.log(`piles ${rounds}, hash ${hash.toString(16).padStart(16, "0")}`);
