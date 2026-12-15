// D1 de pruebas sobre node:sqlite (DatabaseSync): la parte de la API que usa el Worker (prepare/bind/first/all/run y
// batch transaccional), con las migraciones aplicadas. Cuenta las consultas para comprobar el tope por invocación.

import { readdirSync, readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { join } from "node:path";

const MIGRATIONS = new URL("../../migrations/", import.meta.url);

function bindable(v) {
  if (v === undefined) throw new TypeError("D1_TYPE_ERROR: undefined no se puede enlazar");
  if (typeof v === "boolean") return Number(v);
  if (v instanceof ArrayBuffer) return new Uint8Array(v);
  return v;
}

const plain = (row) => (row ? { ...row } : null);

class Statement {
  constructor(d1, sql, params = []) {
    this.d1 = d1;
    this.sql = sql;
    this.params = params;
  }

  bind(...params) {
    return new Statement(this.d1, this.sql, params.map(bindable));
  }

  _stmt() {
    this.d1.queries += 1;
    return this.d1.db.prepare(this.sql);
  }

  async first(column) {
    const row = plain(this._stmt().get(...this.params));
    return column ? (row ? row[column] : null) : row;
  }

  _all() {
    return { success: true, results: this._stmt().all(...this.params).map(plain), meta: {} };
  }

  _run() {
    const r = this._stmt().run(...this.params);
    return { success: true, results: [], meta: { changes: Number(r.changes), last_row_id: Number(r.lastInsertRowid) } };
  }

  async all() {
    return this._all();
  }

  async run() {
    return this._run();
  }
}

export class D1 {
  // `upTo`: aplica solo las migraciones hasta esa (incluida), como una base que aún no se ha actualizado
  constructor({ upTo = null } = {}) {
    this.db = new DatabaseSync(":memory:");
    this.queries = 0;
    const dir = MIGRATIONS.pathname;
    for (const f of readdirSync(dir).filter((x) => x.endsWith(".sql")).sort()) {
      if (upTo && f > upTo) break;
      this.db.exec(readFileSync(join(dir, f), "utf8"));
    }
  }

  prepare(sql) {
    return new Statement(this, sql);
  }

  async batch(statements) {
    this.db.exec("BEGIN");
    try {
      const out = statements.map((s) => (/^\s*SELECT/i.test(s.sql) ? s._all() : s._run()));
      this.db.exec("COMMIT");
      return out;
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }
  }
}
