import argparse
from analyzer import analyze_command
from decoder import decode_powershell_b64, extract_iocs


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Local SOC triage assistant for encoded PowerShell commands and IOCs."
    )
    parser.add_argument(
        "--log",
        required=True,
        help="Raw log line or command string to inspect.",
    )
    args = parser.parse_args()

    decoded = decode_powershell_b64(args.log)
    target_text = str(decoded["decoded"]) if decoded["detected"] else args.log
    iocs = extract_iocs(target_text)

    print("=== DECODED ===")
    print(target_text)
    print("\n=== IOCs ===")
    print(iocs)
    print("\n=== TRIAGE ===")
    print(analyze_command(target_text, iocs))


if __name__ == "__main__":
    main()
