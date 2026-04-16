#!/usr/bin/env python3
"""
Zip Password Cracker

Cracks password-protected ZIP files by testing candidates via external tools
(7z or unzip) and checking process return codes.
"""

from __future__ import annotations

import argparse
import itertools
import logging
import shutil
import string
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator, Optional

from tqdm import tqdm


DEFAULT_SYMBOLS = r"""!@#$%^&*()-_=+[]{};:,.<>/?\|`~"""


@dataclass(frozen=True)
class ToolSpec:
    name: str
    binary: str


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Crack ZIP passwords using brute-force or dictionary attack by calling "
            "external tools (7z/unzip)."
        )
    )
    parser.add_argument("--zip", dest="zip_path", required=True, help="Path to ZIP file")

    attack = parser.add_argument_group("Attack mode")
    attack.add_argument(
        "--wordlist",
        help="Path to dictionary file (one password per line). "
        "If provided, dictionary mode is used.",
    )
    attack.add_argument("--min", dest="min_length", type=int, default=1, help="Minimum length")
    attack.add_argument("--max", dest="max_length", type=int, default=4, help="Maximum length")
    attack.add_argument(
        "--chars",
        help="Explicit character set for brute-force. "
        "If omitted, built from --lower/--upper/--digits/--symbols.",
    )
    attack.add_argument(
        "--lower",
        action="store_true",
        help="Include lowercase letters in generated charset",
    )
    attack.add_argument(
        "--upper",
        action="store_true",
        help="Include uppercase letters in generated charset",
    )
    attack.add_argument(
        "--digits",
        action="store_true",
        help="Include digits in generated charset",
    )
    attack.add_argument(
        "--symbols",
        action="store_true",
        help="Include special symbols in generated charset",
    )
    attack.add_argument(
        "--symbols-set",
        default=DEFAULT_SYMBOLS,
        help="Symbols used when --symbols is set",
    )

    tool = parser.add_argument_group("Tooling")
    tool.add_argument(
        "--tool",
        choices=("auto", "7z", "unzip"),
        default="auto",
        help="Cracking backend. auto prefers 7z first.",
    )
    tool.add_argument(
        "--tool-path",
        help="Explicit path to backend binary (e.g. 7z.exe or unzip).",
    )

    output = parser.add_argument_group("Output and logging")
    output.add_argument(
        "--extract-to",
        default="extracted",
        help="Destination directory for extracted files after success",
    )
    output.add_argument(
        "--log-file",
        default="zip_cracker.log",
        help="Log file path",
    )
    output.add_argument(
        "--verbose",
        action="store_true",
        help="Enable verbose logging to console",
    )
    output.add_argument(
        "--show-attempt",
        type=int,
        default=0,
        metavar="N",
        help="Print current password every N attempts (0 disables)",
    )

    return parser.parse_args()


def setup_logger(log_path: Path, verbose: bool) -> logging.Logger:
    log_path.parent.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger("zip_cracker")
    logger.setLevel(logging.DEBUG)
    logger.handlers.clear()

    file_handler = logging.FileHandler(log_path, encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(
        logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")
    )
    logger.addHandler(file_handler)

    console_level = logging.INFO if verbose else logging.WARNING
    console_handler = logging.StreamHandler(sys.stderr)
    console_handler.setLevel(console_level)
    console_handler.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
    logger.addHandler(console_handler)

    return logger


def detect_tool_from_output(binary: str) -> Optional[str]:
    checks = [
        ("7z", [binary, "-h"], "7-zip"),
        ("unzip", [binary, "-v"], "unzip"),
    ]
    for name, command, marker in checks:
        try:
            probe = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            continue

        output = (probe.stdout + probe.stderr).lower()
        if marker in output:
            return name
    return None


def resolve_tool(tool: str, tool_path: Optional[str], logger: logging.Logger) -> ToolSpec:
    if tool_path:
        binary_path = str(Path(tool_path).expanduser())
        candidate_name = detect_tool_from_output(binary_path)
        if tool == "auto":
            if candidate_name is None:
                raise ValueError(
                    "Could not detect tool type from --tool-path. "
                    "Use --tool 7z or --tool unzip explicitly."
                )
            logger.info("Auto-detected %s from --tool-path", candidate_name)
            return ToolSpec(name=candidate_name, binary=binary_path)

        return ToolSpec(name=tool, binary=binary_path)

    if tool == "7z":
        for name in ("7z", "7za"):
            found = shutil.which(name)
            if found:
                return ToolSpec(name="7z", binary=found)
        raise FileNotFoundError("7z/7za binary was not found in PATH")

    if tool == "unzip":
        found = shutil.which("unzip")
        if not found:
            raise FileNotFoundError("unzip binary was not found in PATH")
        return ToolSpec(name="unzip", binary=found)

    # auto mode: prefer 7z first, fallback to unzip
    for name in ("7z", "7za"):
        found = shutil.which(name)
        if found:
            return ToolSpec(name="7z", binary=found)

    fallback = shutil.which("unzip")
    if fallback:
        return ToolSpec(name="unzip", binary=fallback)

    raise FileNotFoundError(
        "No supported backend found in PATH. Install 7z or unzip, or pass --tool-path."
    )


def build_charset(args: argparse.Namespace) -> str:
    if args.chars is not None:
        return args.chars

    selected = []
    if args.lower:
        selected.append(string.ascii_lowercase)
    if args.upper:
        selected.append(string.ascii_uppercase)
    if args.digits:
        selected.append(string.digits)
    if args.symbols:
        selected.append(args.symbols_set)

    # Practical default for brute-force when user did not provide presets.
    if not selected:
        return string.ascii_lowercase + string.digits
    return "".join(selected)


def validate_args(args: argparse.Namespace) -> None:
    zip_path = Path(args.zip_path)
    if not zip_path.exists() or not zip_path.is_file():
        raise ValueError(f"ZIP file does not exist: {zip_path}")

    if args.wordlist:
        wordlist = Path(args.wordlist)
        if not wordlist.exists() or not wordlist.is_file():
            raise ValueError(f"Wordlist file does not exist: {wordlist}")
        return

    if args.min_length < 1 or args.max_length < 1:
        raise ValueError("--min and --max must be >= 1")
    if args.min_length > args.max_length:
        raise ValueError("--min cannot be greater than --max")

    charset = build_charset(args)
    if not charset:
        raise ValueError("Charset is empty. Provide --chars or enable character groups.")


def estimate_total_combinations(charset_len: int, min_len: int, max_len: int) -> int:
    return sum(charset_len**length for length in range(min_len, max_len + 1))


def brute_force_candidates(charset: str, min_len: int, max_len: int) -> Iterator[str]:
    for length in range(min_len, max_len + 1):
        for candidate_tuple in itertools.product(charset, repeat=length):
            yield "".join(candidate_tuple)


def count_wordlist_candidates(wordlist_path: Path) -> int:
    total = 0
    with wordlist_path.open("r", encoding="utf-8", errors="ignore") as handle:
        for line in handle:
            if line.strip():
                total += 1
    return total


def dictionary_candidates(wordlist_path: Path) -> Iterator[str]:
    with wordlist_path.open("r", encoding="utf-8", errors="ignore") as handle:
        for line in handle:
            candidate = line.rstrip("\r\n")
            if candidate:
                yield candidate


def run_password_test(tool: ToolSpec, zip_path: Path, password: str) -> int:
    if tool.name == "7z":
        command = [tool.binary, "t", "-y", f"-p{password}", str(zip_path)]
    elif tool.name == "unzip":
        command = [tool.binary, "-t", "-P", password, str(zip_path)]
    else:
        raise ValueError(f"Unsupported tool: {tool.name}")

    result = subprocess.run(
        command,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    return result.returncode


def extract_with_password(
    tool: ToolSpec,
    zip_path: Path,
    password: str,
    extract_to: Path,
) -> None:
    extract_to.mkdir(parents=True, exist_ok=True)

    if tool.name == "7z":
        command = [tool.binary, "x", "-y", f"-p{password}", f"-o{extract_to}", str(zip_path)]
    else:
        command = [tool.binary, "-o", "-P", password, str(zip_path), "-d", str(extract_to)]

    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        stderr = result.stderr.strip() or "Unknown extraction error"
        raise RuntimeError(f"Extraction failed ({tool.name}): {stderr}")


def format_duration(seconds: float) -> str:
    sec = int(seconds)
    hours, rem = divmod(sec, 3600)
    minutes, sec = divmod(rem, 60)
    return f"{hours:02d}:{minutes:02d}:{sec:02d}"


def crack_password(
    tool: ToolSpec,
    zip_path: Path,
    candidates: Iterable[str],
    total_candidates: int,
    show_attempt_every: int,
    logger: logging.Logger,
    mode_label: str,
) -> tuple[Optional[str], int, float, bool]:
    attempts = 0
    start_time = time.perf_counter()
    interrupted = False
    found_password: Optional[str] = None

    progress = tqdm(
        total=total_candidates if total_candidates > 0 else None,
        unit="try",
        dynamic_ncols=True,
        desc=f"{mode_label}/{tool.name}",
    )

    try:
        for candidate in candidates:
            attempts += 1
            code = run_password_test(tool, zip_path, candidate)
            progress.update(1)

            if show_attempt_every > 0 and attempts % show_attempt_every == 0:
                progress.write(f"[attempt {attempts}] current='{candidate}'")

            if attempts % 5000 == 0:
                progress.set_postfix({"last_len": len(candidate)}, refresh=False)

            if code == 0:
                found_password = candidate
                break
    except KeyboardInterrupt:
        interrupted = True
        logger.warning("Interrupted by user after %d attempts", attempts)
    finally:
        progress.close()

    elapsed = time.perf_counter() - start_time
    return found_password, attempts, elapsed, interrupted


def main() -> int:
    args = parse_args()
    zip_path = Path(args.zip_path).expanduser().resolve()
    log_path = Path(args.log_file).expanduser()
    extract_to = Path(args.extract_to).expanduser()

    logger = setup_logger(log_path, args.verbose)
    logger.info("Starting Zip Password Cracker")

    try:
        validate_args(args)
        tool = resolve_tool(args.tool, args.tool_path, logger)
    except (ValueError, FileNotFoundError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        logger.error("%s", exc)
        return 2

    logger.info("Target ZIP: %s", zip_path)
    logger.info("Backend: %s (%s)", tool.name, tool.binary)

    if args.wordlist:
        mode_label = "dictionary"
        wordlist_path = Path(args.wordlist).expanduser().resolve()
        total_candidates = count_wordlist_candidates(wordlist_path)
        candidates = dictionary_candidates(wordlist_path)
        logger.info("Mode: dictionary, candidates=%d, wordlist=%s", total_candidates, wordlist_path)
        if total_candidates == 0:
            print("[ERROR] Wordlist contains no non-empty candidates.", file=sys.stderr)
            logger.error("Wordlist is empty: %s", wordlist_path)
            return 2
    else:
        mode_label = "bruteforce"
        charset = build_charset(args)
        total_candidates = estimate_total_combinations(
            charset_len=len(charset),
            min_len=args.min_length,
            max_len=args.max_length,
        )
        candidates = brute_force_candidates(charset, args.min_length, args.max_length)
        logger.info(
            "Mode: brute-force, min=%d, max=%d, charset_len=%d, total=%d",
            args.min_length,
            args.max_length,
            len(charset),
            total_candidates,
        )

    found, attempts, elapsed, interrupted = crack_password(
        tool=tool,
        zip_path=zip_path,
        candidates=candidates,
        total_candidates=total_candidates,
        show_attempt_every=args.show_attempt,
        logger=logger,
        mode_label=mode_label,
    )

    speed = attempts / elapsed if elapsed > 0 else 0.0
    logger.info(
        "Completed search: attempts=%d, elapsed=%s, speed=%.2f try/s, interrupted=%s",
        attempts,
        format_duration(elapsed),
        speed,
        interrupted,
    )

    if interrupted:
        print(
            f"\n[STOPPED] Interrupted by user after {attempts} attempts "
            f"({speed:.2f} try/s, elapsed {format_duration(elapsed)})."
        )
        return 130

    if not found:
        print(
            f"\n[NOT FOUND] Password not found after {attempts} attempts "
            f"({speed:.2f} try/s, elapsed {format_duration(elapsed)})."
        )
        logger.warning("Password not found")
        return 1

    print(
        f"\n[SUCCESS] Password found: {found}\n"
        f"Attempts: {attempts} | Speed: {speed:.2f} try/s | Elapsed: {format_duration(elapsed)}"
    )
    logger.info("Password found after %d attempts", attempts)

    try:
        extract_with_password(tool, zip_path, found, extract_to)
    except RuntimeError as exc:
        print(f"[ERROR] Password found but extraction failed: {exc}", file=sys.stderr)
        logger.error("%s", exc)
        return 3

    print(f"[EXTRACTED] Files extracted to: {extract_to.resolve()}")
    logger.info("Extraction completed into: %s", extract_to.resolve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
