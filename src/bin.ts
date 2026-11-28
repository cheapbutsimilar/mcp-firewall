#!/usr/bin/env node
import { EXIT_ERROR, main } from './cli.js';

main(process.argv.slice(2)).then(
  (code) => {
    // A negative code means a long-running mode (the MCP server) owns the process.
    if (code >= 0) process.exitCode = code;
  },
  (err: unknown) => {
    process.stderr.write(`error: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exitCode = EXIT_ERROR;
  },
);
