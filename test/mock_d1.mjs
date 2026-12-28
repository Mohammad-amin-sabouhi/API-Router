/* D1 emulator over node:sqlite — mirrors the Cloudflare D1 binding API */
import { DatabaseSync } from 'node:sqlite';

export class MockD1 {
  constructor() {
    this.db = new DatabaseSync(':memory:');
    this.db.exec('PRAGMA journal_mode = MEMORY;');
  }
  prepare(sql) {
    const stmt = new MockStmt(this.db, sql);
    return stmt;
  }
  exec(sql) { this.db.exec(sql); }
}

class MockStmt {
  constructor(db, sql) {
    this.db = db;
    this.sql = sql;
    this.params = [];
  }
  bind(...args) {
    if (!this._clone) { this._clone = new MockStmt(this.db, this.sql); }
    this._clone.params = args;
    return this._clone;
  }
  _getStmt() {
    /* allow calling .run()/.all()/.first() directly or after bind */
    const params = this._clone ? this._clone.params : this.params;
    const sql = this.sql;
    try {
      return { stmt: this.db.prepare(sql), params };
    } catch (e) {
      throw new Error('SQL prepare failed: ' + sql + '\n' + e.message);
    }
  }
  async run() {
    const { stmt, params } = this._getStmt();
    const info = stmt.run(...params);
    return { meta: { changes: info.changes, last_row_id: Number(info.lastInsertRowid) } };
  }
  async all() {
    const { stmt, params } = this._getStmt();
    const rows = stmt.all(...params);
    return { results: rows, meta: { rows_read: rows.length, rows_written: 0 } };
  }
  async first() {
    const { stmt, params } = this._getStmt();
    const row = stmt.get(...params);
    return row === undefined ? null : row;
  }
}
