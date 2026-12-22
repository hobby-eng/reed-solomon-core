#!/usr/bin/env node
// Runs the probe built for wasm32-unknown-unknown, where usize has 32 bits, as the program `said`.
import { readFileSync, writeSync } from "node:fs";
// SAID_WASM names the module.
const file = process.env.SAID_WASM;
const { instance } = await WebAssembly.instantiate(readFileSync(file), {});
const { memory, line_room, line_answer, answer_free } = instance.exports;
for (const line of readFileSync(0).toString("latin1").split("\n").slice(0, -1)) {
  const bytes = Buffer.from(line, "latin1");
  const at = line_room(bytes.length);
  new Uint8Array(memory.buffer).set(bytes, at);
  const answer = line_answer(at, bytes.length) >>> 0;
  const length = new DataView(memory.buffer).getUint32(answer, true);
  const text = Buffer.from(new Uint8Array(memory.buffer, answer + 4, length));
  for (let done = 0; done < length; ) done += writeSync(1, text, done);
  answer_free(answer, length + 4);
}
