/** Raised when a target cannot be resolved or analysed at all (CLI exit code 3). */
export class ScanError extends Error {
  override name = 'ScanError';
}
