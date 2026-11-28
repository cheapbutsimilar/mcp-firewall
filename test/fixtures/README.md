# Test fixtures

`malicious/` contains **inert, deliberately malicious-looking samples** used to test the
detection engines. They are never executed by the test suite (mcp-firewall only reads files),
all hosts are reserved or invalid (`*.invalid`, `example.com`, documentation IP ranges) and
no sample contains a working payload. Do not run them.

`benign/` contains clean samples that must always be reported as `SAFE`.
