"""
Brute-Force / Şübhəli Giriş Aşkarlayıcısı
-------------------------------------------
SSH auth.log formatındakı log faylını analiz edir, hər bir IP ünvanı üçün
müəyyən vaxt pəncərəsi (default: 60 saniyə) daxilində neçə uğursuz giriş
cəhdi olduğunu hesablayır. Əgər bir IP həmin pəncərədə həddi (default: 5)
aşarsa, bunu "ALERT" (brute-force şübhəsi) kimi qeyd edir.

İstifadə:
    python3 brute_force_detector.py sample_auth.log
    python3 brute_force_detector.py sample_auth.log --threshold 4 --window 30
    python3 brute_force_detector.py sample_auth.log --json report.json
"""

import argparse
import json
import re
import sys
from collections import defaultdict
from datetime import datetime

# "Failed password for <user> from <ip> port <port> ssh2" sətirlərini tutan regex
FAILED_LOGIN_PATTERN = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"\S+\s+sshd\[\d+\]:\s+Failed password for\s+"
    r"(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>[\d.]+)\s+port\s+(?P<port>\d+)"
)

CURRENT_YEAR = datetime.now().year


def parse_log_line(line: str):
    """Bir log sətrini parse edir, uyğun gəlmirsə None qaytarır."""
    match = FAILED_LOGIN_PATTERN.match(line)
    if not match:
        return None

    data = match.groupdict()
    timestamp_str = f"{CURRENT_YEAR} {data['month']} {data['day']} {data['time']}"
    try:
        timestamp = datetime.strptime(timestamp_str, "%Y %b %d %H:%M:%S")
    except ValueError:
        return None

    return {
        "timestamp": timestamp,
        "user": data["user"],
        "ip": data["ip"],
    }


def analyze_log(filepath: str, threshold: int, window_seconds: int):
    """
    Log faylını oxuyur və hər IP üçün uğursuz cəhdlərin siyahısını toplayır.
    Sonra hər IP-nin cəhdlərini sliding-window məntiqi ilə yoxlayaraq,
    threshold-u aşan pəncərələri "alert" kimi qaytarır.
    """
    attempts_by_ip = defaultdict(list)

    with open(filepath, "r", encoding="utf-8") as f:
        for line in f:
            parsed = parse_log_line(line)
            if parsed:
                attempts_by_ip[parsed["ip"]].append(parsed)

    alerts = []

    for ip, attempts in attempts_by_ip.items():
        # Vaxta görə sırala
        attempts.sort(key=lambda a: a["timestamp"])

        # Sliding window: hər cəhddən başlayaraq window_seconds daxilində
        # neçə cəhd olduğunu yoxlayırıq
        for i, start_attempt in enumerate(attempts):
            window_attempts = [
                a for a in attempts[i:]
                if (a["timestamp"] - start_attempt["timestamp"]).total_seconds() <= window_seconds
            ]
            if len(window_attempts) >= threshold:
                alerts.append({
                    "ip": ip,
                    "attempt_count": len(window_attempts),
                    "window_seconds": window_seconds,
                    "first_attempt": window_attempts[0]["timestamp"].isoformat(),
                    "last_attempt": window_attempts[-1]["timestamp"].isoformat(),
                    "targeted_users": sorted(set(a["user"] for a in window_attempts)),
                })
                break  # Bu IP üçün artıq alert veriləndən sonra növbəti IP-yə keç

    return {
        "total_failed_attempts": sum(len(v) for v in attempts_by_ip.values()),
        "unique_ips": len(attempts_by_ip),
        "alerts": sorted(alerts, key=lambda a: a["attempt_count"], reverse=True),
    }


def print_report(report: dict, threshold: int, window_seconds: int):
    print("=" * 60)
    print("BRUTE-FORCE AŞKARLAYICISI - RAPORT")
    print("=" * 60)
    print(f"Cəmi uğursuz cəhd sayı : {report['total_failed_attempts']}")
    print(f"Unikal IP sayı         : {report['unique_ips']}")
    print(f"Threshold / Pəncərə    : {threshold} cəhd / {window_seconds} saniyə")
    print("-" * 60)

    if not report["alerts"]:
        print("Heç bir şübhəli aktivlik aşkarlanmadı.")
        return

    print(f"{len(report['alerts'])} ŞÜBHƏLİ IP AŞKARLANDI:\n")
    for alert in report["alerts"]:
        print(f"  [ALERT] IP: {alert['ip']}")
        print(f"          Cəhd sayı        : {alert['attempt_count']} "
              f"({alert['window_seconds']} saniyə ərzində)")
        print(f"          İlk cəhd         : {alert['first_attempt']}")
        print(f"          Son cəhd         : {alert['last_attempt']}")
        print(f"          Hədəf istifadəçi : {', '.join(alert['targeted_users'])}")
        print()


def main():
    parser = argparse.ArgumentParser(
        description="SSH auth.log faylında brute-force cəhdlərini aşkarlayır."
    )
    parser.add_argument("logfile", help="Analiz ediləcək log faylının yolu")
    parser.add_argument(
        "--threshold", type=int, default=5,
        help="Alert üçün minimum uğursuz cəhd sayı (default: 5)"
    )
    parser.add_argument(
        "--window", type=int, default=60,
        help="Vaxt pəncərəsi, saniyə ilə (default: 60)"
    )
    parser.add_argument(
        "--json", metavar="FILE",
        help="Nəticəni JSON formatında bu fayla yazır"
    )

    args = parser.parse_args()

    try:
        report = analyze_log(args.logfile, args.threshold, args.window)
    except FileNotFoundError:
        print(f"Xəta: '{args.logfile}' faylı tapılmadı.", file=sys.stderr)
        sys.exit(1)

    print_report(report, args.threshold, args.window)

    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
        print(f"\nNəticə JSON formatında yazıldı: {args.json}")


if __name__ == "__main__":
    main()
