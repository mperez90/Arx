// 0.1.2 · nombres: el JSON canónico del Worker da los mismos bytes que el de los nodos (Python), también con un
// sustituto suelto (un nombre de fichero que no es UTF-8): JSON.stringify lo escribe \udcXX en minúsculas.

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { canonical } from "../src/canary.js";
import { hex } from "../src/envelope.js";

const V = JSON.parse(readFileSync(new URL("../../../tests/vectors/canonical_json.json", import.meta.url), "utf8"));

test("los mismos bytes que Python", () => {
  for (const c of V.cases) assert.equal(hex(canonical(c.obj)), c.hex, c.why);
});
