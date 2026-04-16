# Zip Password Cracker

`Zip Password Cracker` is a simple educational ZIP password recovery CLI tool.
It uses candidate generation (`itertools.product`) and external command-line tools (`7z` or `unzip`) to test passwords until one succeeds.

## Features

- Brute-force attack with configurable length range (`--min` to `--max`)
- Fully configurable character set (`--chars`)
- Dictionary attack mode (`--wordlist`)
- External CLI execution only (`7z` / `unzip` via `subprocess`)
- Automatic tool selection (`--tool auto`, prefers `7z`)
- Progress bar with attempts, speed, and ETA (`tqdm`)
- Graceful stop on `Ctrl+C`
- File logging (`--log-file`)
- Optional periodic display of current password attempts (`--show-attempt`)

## Legal and Ethical Notice

Use this tool **only** on archives you own or have explicit permission to test.
Unauthorized password cracking may be illegal in your jurisdiction.
You are solely responsible for compliant and ethical use.

## Performance Warning

Brute-force scales exponentially:

- Search space is approximately `len(charset) ** password_length`
- Increasing length by 1 can multiply runtime dramatically
- Prefer dictionary attack when possible

For non-trivial passwords, brute-force can take a very long time.

## Requirements

- Python 3.9+ (tested with modern Python)
- At least one external extraction tool available:
  - `7z` (recommended)
  - `unzip`

Install the Python dependency:

```bash
pip install -r requirements.txt
```

## Installation

```bash
git clone <your-repo-url>
cd "Zip Password Cracker"
pip install -r requirements.txt
```

Make sure `7z` or `unzip` is in your `PATH`, or pass `--tool-path`.

## Usage

### Brute-force (basic)

```bash
python zip_cracker.py --zip file.zip --min 1 --max 6 --chars "abcdefghijklmnopqrstuvwxyz0123456789"
```

### Brute-force with custom output and logging

```bash
python zip_cracker.py \
  --zip file.zip \
  --min 1 \
  --max 5 \
  --chars "abc123!@" \
  --extract-to ./output \
  --log-file ./cracker.log \
  --show-attempt 5000
```

### Dictionary attack

```bash
python zip_cracker.py --zip file.zip --wordlist words.txt
```

### Force a specific backend

```bash
python zip_cracker.py --zip file.zip --wordlist words.txt --tool 7z
python zip_cracker.py --zip file.zip --wordlist words.txt --tool unzip
```

### Use a custom binary path

```bash
python zip_cracker.py --zip file.zip --wordlist words.txt --tool-path "C:\Program Files\7-Zip\7z.exe"
```

## CLI Reference

```text
required:
  --zip PATH              Path to target ZIP file

attack mode:
  --wordlist PATH         Dictionary mode (one password per line)
  --min N                 Minimum length for brute-force (default: 1)
  --max N                 Maximum length for brute-force (default: 4)
  --chars TEXT            Character set for brute-force

tooling:
  --tool {auto,7z,unzip}  Tool backend selection (default: auto)
  --tool-path PATH        Explicit path to tool binary

output/logging:
  --extract-to PATH       Extraction directory on success (default: ./extracted)
  --log-file PATH         Log file path (default: ./zip_cracker.log)
  --verbose               Verbose console logging
  --show-attempt N        Print current tested password every N attempts
```

## Example Archive

The `examples/` folder contains:

- `sample.txt` (original file content)
- `sample_protected.zip` (password-protected ZIP for testing)

Demo password for `sample_protected.zip`: `a1`

Example test command:

```bash
python zip_cracker.py --zip examples/sample_protected.zip --wordlist demo_words.txt
```

## Notes

- The tool validates password candidates by checking command return codes.
- On success (`exit code 0`), it extracts the archive and stops immediately.
- This project intentionally does **not** use `zipfile.extractall(pwd=...)` for cracking logic.

## License

MIT License. See [LICENSE](LICENSE).
