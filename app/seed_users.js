'use strict';

/**
 * Lab test accounts, shared by both apps.
 * These are FAKE credentials for a localhost-only lab — never reuse them anywhere.
 *
 * `alice` deliberately has a weak password that appears in common wordlists,
 * so the brute-force demonstration has something to find.
 */
module.exports = [
  { username: 'admin',   password: 'Adm1n!NVPL-2026', role: 'admin' },
  { username: 'alice',   password: 'sunshine1',       role: 'user'  },
  { username: 'bob',     password: 'B0b#Lab-Pass',    role: 'user'  },
  { username: 'charlie', password: 'Ch@rlie_2026',    role: 'user'  },
];
