#!/usr/bin/env python3
"""
Convert the public MALVORA / Webamooz threat-intelligence feed (CC BY 4.0)
into a clean, false-positive-filtered payload ready for signing into a Separ `.sepr`
schema=2 offline threat-rules bundle (using SignSeparRules.java).

ZERO private keys or signing secrets are stored here.

Examples:
  # Fetch live from GitHub and generate payload:
  python tools/malvora_to_sepr.py --seq 8 --version 2026.12.24-v8 --out malvora_payload.txt

  # Use a local clone/snapshot directory containing indicators.csv and samples_sha256.csv:
  python tools/malvora_to_sepr.py --local ./malvora_raw --seq 8 --version 2026.12.24-v8 --out malvora_payload.txt
"""
import argparse
import csv
import datetime
import io
import os
import re
import time
import urllib.request

RAW_BASE = "https://raw.githubusercontent.com/hregy/malvora/main/iocs"
MAX_ENTRIES = 1900  # Leave headroom under SignedRulesVerifier.MAX_ENTRIES (2000)

SHARED_HOST_APEXES = {
    "github.io", "githubusercontent.com", "trycloudflare.com", "pages.dev",
    "workers.dev", "vercel.app", "netlify.app", "web.app", "firebaseapp.com",
    "onrender.com", "sites.google.com", "forms.gle", "storage.googleapis.com",
    "google.com", "googleapis.com", "telegram.org", "t.me", "telegram.me",
    "cloudflare.com", "ngrok.io", "ngrok-free.app", "loca.lt",
}

OFFICIAL_PROTECTED_DOMAINS = {
    "adliran.ir", "sana.adliran.ir", "eblagh.adliran.ir", "post.ir", "tracking.post.ir",
    "shaparak.ir", "bmi.ir", "baambank.ir", "sadadpsp.ir", "bankmellat.ir", "behpardakht.com",
    "bsi.ir", "tejaratbank.ir", "banksepah.ir", "sb24.ir", "sep.ir", "blubank.com",
    "bpi.ir", "pep.co.ir", "wepod.ir", "tara360.ir", "snapppay.ir", "snapp.ir",
    "torob.com", "nobitex.ir", "ramzinex.com", "tabdeal.org", "wallex.ir", "exir.io",
    "bitpin.ir", "tetherland.com", "excoino.com", "refah-bank.ir", "bki.ir",
    "bank-maskan.ir", "zarinpal.com", "rahvar120.ir", "epolice.ir", "my.gov.ir",
    "gov.ir", "tax.gov.ir", "my.tax.gov.ir", "hemayat.mcls.gov.ir", "sfara.ir",
    "shoma.sfara.ir", "postbank.ir", "qmb.ir", "shahr-bank.ir", "ttbank.ir",
    "divar.ir", "ikco.ir", "esale.ikco.ir", "mydigipay.com", "digipay.ir",
    "asanpardakht.ir", "asanpardakht.net", "myket.ir", "cafebazaar.ir", "digikala.com",
}

EXCLUDED_GENERIC_PACKAGES = {
    "fox.com", "android", "com.android.chrome", "com.android.vending",
    "com.google.android.gms", "com.google.android.youtube", "org.telegram.messenger",
    "ir.separ.android", "ir.separ.android.play", "ir.divar", "ir.mservices.market",
    "com.farsitel.bazaar", "com.digikala", "ir.tara360.app",
}

DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?)+$"
)
PKG_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def load_text(filename: str, local_dir: str | None) -> str:
    if local_dir:
        path = os.path.join(local_dir, filename)
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    url = f"{RAW_BASE}/{filename}"
    for attempt in range(5):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Separ-Rules-Builder/1.5"})
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.read().decode("utf-8", errors="replace")
        except Exception:
            if attempt == 4:
                raise
            time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"Failed to download {filename}")


def clean_field(text: str, fallback: str) -> str:
    val = (text or "").replace("|", "/").replace("\r", " ").replace("\n", " ").strip()
    return val if val else fallback


def is_safe_domain(dom: str) -> bool:
    if not dom or len(dom) < 4 or "*" in dom or " " in dom:
        return False
    if dom in SHARED_HOST_APEXES or dom in OFFICIAL_PROTECTED_DOMAINS:
        return False
    if any(dom.endswith("." + off) for off in OFFICIAL_PROTECTED_DOMAINS):
        return False
    return bool(DOMAIN_RE.match(dom))


def is_safe_package(pkg: str) -> bool:
    if not pkg or pkg in EXCLUDED_GENERIC_PACKAGES:
        return False
    return bool(PKG_RE.match(pkg))


def main() -> int:
    ap = argparse.ArgumentParser(description="Build Separ schema=2 .sepr payload from MALVORA CSVs")
    ap.add_argument("--local", help="Directory containing indicators.csv and samples_sha256.csv")
    ap.add_argument("--seq", type=int, required=True, help="Monotonic sequence number (> bundled 7)")
    ap.add_argument("--version", required=True, help="Version label, e.g. 2026.12.24-v8")
    ap.add_argument("--date", default=datetime.date.today().isoformat(), help="ISO date YYYY-MM-DD")
    ap.add_argument("--out", required=True, help="Output unsigned payload path")
    args = ap.parse_args()

    if args.seq <= 7:
        raise SystemExit("ERROR: --seq must be > 7 (Separ v1.5.0 bundled seq is 7).")
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", args.date):
        raise SystemExit("ERROR: --date must be YYYY-MM-DD.")

    ind_text = load_text("indicators.csv", args.local)
    samp_text = load_text("samples_sha256.csv", args.local)

    seen = set()
    records = []
    source = "MALVORA/Webamooz"

    for row in csv.DictReader(io.StringIO(ind_text)):
        rtype = (row.get("type") or "").strip().lower()
        val = (row.get("indicator") or "").strip().lower().rstrip(".")
        fam = clean_field(row.get("family"), "فیشینگ/بدافزار")
        if rtype == "domain" and is_safe_domain(val):
            key = ("domain", val)
            if key not in seen:
                seen.add(key)
                records.append(f"domain|{val}|high|{source}|دامنه شناخته‌شده فیشینگ/بدافزار ({fam})")

    for row in csv.DictReader(io.StringIO(samp_text)):
        sha = (row.get("sha256") or "").strip().lower()
        pkg = (row.get("package") or "").strip().lower()
        fam = clean_field(row.get("family"), "بدافزار اندروید")
        if HEX64_RE.match(sha):
            key = ("apk", sha)
            if key not in seen:
                seen.add(key)
                records.append(f"apk|{sha}|high|{source}|هش بدافزار اندروید ({fam})")
        if is_safe_package(pkg):
            key = ("package", pkg)
            if key not in seen:
                seen.add(key)
                records.append(f"package|{pkg}|high|{source}|شناسه بسته تکراری بیلدر بدافزار ({fam})")

    records.sort()
    if len(records) > MAX_ENTRIES:
        records = records[:MAX_ENTRIES]

    lines = [
        "# Separ Offline Threat-Rules Payload (unsigned; sign with SignSeparRules.java)",
        "# Attribution: MALVORA / Webamooz — https://malvora.webamooz.com (CC BY 4.0)",
        f"version={args.version}",
        f"seq={args.seq}",
        f"date={args.date}",
        "schema=2",
        *records,
    ]
    payload = "\n".join(lines) + "\n"
    with open(args.out, "w", encoding="utf-8", newline="\n") as f:
        f.write(payload)

    dom_n = sum(1 for r in records if r.startswith("domain|"))
    pkg_n = sum(1 for r in records if r.startswith("package|"))
    apk_n = sum(1 for r in records if r.startswith("apk|"))
    print(f"WROTE {args.out}: total={len(records)} (domains={dom_n}, packages={pkg_n}, apks={apk_n}, bytes={len(payload.encode('utf-8'))})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
