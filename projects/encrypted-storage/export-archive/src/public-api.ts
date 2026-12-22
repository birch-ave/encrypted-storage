/*
 * Export archive: a vault's files as one ZIP, readable with any unzip tool.
 *
 * A secondary entry point of its own so that zip.js stays out of the main
 * `@birch-ave/encrypted-storage` barrel, which the apps load up front. Load it lazily.
 */
export {
  ExportArchiveWriter,
  EXPORT_ARCHIVE_FORMAT,
  EXPORT_ARCHIVE_VERSION,
  EXPORT_MANIFEST_NAME,
  EXPORT_INNER_ARCHIVE_NAME,
  sanitizeEntryName,
} from './export-archive';
export type {
  ExportArchiveFile,
  ExportArchiveManifest,
  ExportArchiveOptions,
  AddFileOptions,
} from './export-archive';
