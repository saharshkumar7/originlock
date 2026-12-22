// Lets the engine look inside gzip and zlib data. Kept apart so the engine itself has no Node imports.
import { unzipSync } from 'node:zlib';

/** Returns null for anything that is not compressed text, or that would unpack to more than 1 MB. */
export function inflate(bytes) {
  try { return unzipSync(bytes, { maxOutputLength: 1_000_000 }); } catch { return null; }
}
