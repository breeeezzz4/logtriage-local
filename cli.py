import argparse
from pathlib import Path
from analyzer import analyze_command
from decoder import decode_powershell_b64, extract_iocs


def process_entry(raw_line: str, skip_llm: bool = False) -> None:
    line = raw_line.strip()
    if not line:
        return

    decoded = decode_powershell_b64(line)
    target_text = str(decoded["decoded"]) if decoded["detected"] else line
    iocs = extract_iocs(target_text)

    print("=== DECODED ===")
    print(target_text)
    print("\n=== IOCs ===")
    print(iocs)

    if not skip_llm:
        print("\n=== TRIAGE ===")
        print(analyze_command(target_text, iocs))
    print("-" * 50)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Local SOC triage assistant for encoded PowerShell commands and IOCs."
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--log", help="Single raw log line or command string to inspect.")
    group.add_argument("--file", help="Path to a text file containing one log entry per line.")
    parser.add_argument(
        "--no-llm",
        action="store_true",
        help="Run deterministic decoding and IOC extraction only, skipping Ollama.",
    )
    args = parser.parse_args()

    if args.log:
        process_entry(args.log, skip_llm=args.no_llm)
        return

    log_path = Path(args.file)
    if not log_path.is_file():
        raise FileNotFoundError(f"Log file not found: {log_path}")

    for line in log_path.read_text(encoding="utf-8").splitlines():
        process_entry(line, skip_llm=args.no_llm)


if __name__ == "__main__":
    main()
