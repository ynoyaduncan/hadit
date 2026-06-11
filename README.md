# hadit

Security header auditor for URL lists exported from log archives. The tool sends one GET request per URL, checks a fixed set of response headers, and reports a score against a caller-supplied threshold.

## Quick start

```sh
git clone https://github.com/ynoyaduncan/hadit.git
cd hadit
go build -o hadit .
cat > urls.txt <<'EOF'
https://alpha.test/
https://beta.test/login
EOF
./hadit urls.txt --min-score 3
```

Sample output:

```text
URL                                              SCORE   MIN  ISSUES
https://alpha.test/                              5/6       3  Permissions-Policy
https://beta.test/login                          6/6       3  ok
https://legacy.test/                             2/6       3  Content-Security-Policy, Strict-Transport-Security, ...
```

## What is checked

The score is the number of satisfied rules. Each rule contributes at most one point.

- `Content-Security-Policy`: must contain `default-src` or `script-src`.
- `Strict-Transport-Security`: must include `max-age` of at least 15552000 seconds.
- `X-Content-Type-Options`: must be `nosniff`.
- `X-Frame-Options`: must be `DENY` or `SAMEORIGIN`.
- `Referrer-Policy`: must be present and must not be `unsafe-url`.
- `Permissions-Policy`: must be present.

## Options

| Flag | Default | Purpose |
| --- | --- | --- |
| `--min-score` | `3` | Lowest score that counts as a pass. |
| `--timeout` | `10s` | Per-request timeout for the HTTP client. |
| `--json` | `false` | Emit a JSON report instead of the table. |

Exit status is `0` when every URL meets the threshold, `1` when any URL fails or cannot be fetched, and `2` for usage or input errors.

## Input format

`urls.txt` contains one absolute `http` or `https` URL per line. Blank lines and lines beginning with `#` are ignored.

## Development

```sh
gofmt -w .
go vet ./...
go test ./...
```

## Limitations

The auditor follows redirects and evaluates the final response. It does not parse page content, execute JavaScript, or replace a full browser-based security review. Scores are a compact heuristic, not a compliance certification.

## License

MIT. See `LICENSE`.
