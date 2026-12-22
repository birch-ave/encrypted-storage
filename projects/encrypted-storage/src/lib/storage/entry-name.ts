/**
 * Whether `name` can name a single file or folder inside a directory.
 *
 * The browser's own `FileSystemDirectoryHandle` refuses anything else with a
 * `TypeError`. Handles this library implements itself (the native ones, which
 * turn names into paths by joining strings) and code that copies entries from
 * one place to another must apply the same rule, because the names are not
 * always the app's own: a cloud folder can hold a file literally called
 * `../other-vault/vault.json`, and a restore would otherwise write it there.
 */
export function isValidEntryName(name: unknown): name is string {
  return (
    typeof name === 'string' &&
    name !== '' &&
    name !== '.' &&
    name !== '..' &&
    !/[/\\\0]/.test(name)
  );
}

/** Throws the `TypeError` a real directory handle throws for a name it does not allow. */
export function assertValidEntryName(name: unknown): asserts name is string {
  if (!isValidEntryName(name)) throw new TypeError('Name is not allowed.');
}
