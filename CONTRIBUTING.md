# Contributing

**Bug reports and questions** are welcome as issues. For anything that could be a
vulnerability, follow [SECURITY.md](SECURITY.md) instead.

**Pull requests:** please open an issue first and wait for an answer. This code
protects people's documents, so changes are few and reviewed slowly, and we would
rather say no before you have done the work. Contributions are accepted under the
[Apache License 2.0](LICENSE).

## Working on it

Needs Node 22.22.2 or later.

```bash
npm ci
npm test
npm run build   # result in dist/encrypted-storage
```

## Rules

- **Existing vaults must keep opening.** Never rename a format string: `lox/4/…`,
  `dox-vault-master-v1`, the `LOX` file header, the vault types `dox` and `pix`.
- **`docs/vault.md` is the specification.** Change it together with any code that
  changes the format, key handling or file layout. `vault-format.spec.ts` decrypts
  a vault following only that page.
- **`tools/lox-decrypt.mjs` shares no code with the library.** It is an independent
  check of the specification, so keep it that way.
- **`local-file-vault/` must not import from the primary entry point,** or desktop
  apps would have to install Capacitor.
- A security fix comes with a test that fails without it.
