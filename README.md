# websast

A lightweight **static application security testing (SAST)** scanner for web source code — a mini-Semgrep in a single file, standard library only.

Flags insecure patterns across PHP, JavaScript/TypeScript, and Python, plus hardcoded secrets:

- **PHP**: SQL built from `$_GET/$_POST`, `echo` of user input (XSS), `system/exec/...` injection, dynamic `include/require` (LFI/RFI).
- **JS/TS**: `innerHTML` from untrusted data, `eval()`, `document.write`.
- **Python**: `shell=True`, `os.system`, unsafe `yaml.load`, `pickle.loads`.
- **Secrets**: generic API keys/passwords, AWS access-key ids, embedded private keys.

## Usage
```bash
python websast.py ./my-project
python websast.py app.php --json
python websast.py ./src --min-severity high
```

## Example
```
[HIGH  ] php-sql-concat  app.php:42
         User input concatenated into SQL query (SQL injection)
         > $r = mysqli_query($db, "SELECT * FROM u WHERE id=".$_GET['id']);
```

Exit code `1` if any high-severity finding exists — drop it into CI.

## Scope & ethics
Scan code you own or are authorized to review. Pattern-based triage: results indicate risky patterns, not proven exploitability.

MIT licensed.
