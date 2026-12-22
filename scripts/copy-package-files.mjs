// Adds the files that live at the root of the repository to the built package.
// ng-packagr only takes assets from inside the library's own folder.
import { cpSync } from 'node:fs';

const FILES = [
  'README.md',
  'CHANGELOG.md',
  'LICENSE',
  'NOTICE',
  'docs/vault.md',
  'tools/lox-decrypt.mjs',
];

for (const file of FILES) cpSync(file, `dist/encrypted-storage/${file}`);
