#!/usr/bin/env python3
"""Build the embedded datacenter database for LobbyLock.

Inputs (official provider feeds, downloaded by the caller):
  feeds/vultr.csv   https://geofeed.constant.com/?csv
  feeds/gcp.json    https://www.gstatic.com/ipranges/cloud.json
  feeds/az.json     Azure Service Tags (download id 56519)
Optional:
  --cod-log cod_latency_log.csv   IPs seen in real COD QoS sweeps; their regions get cod=true

Output: regions.json.gz with
  {"generated": "...", "regions": [{key, provider, city, cc, continent, lat, lon, cod, prefixes:[...]}]}

Usage: python3 -I gen_regions.py --feeds DIR --out FILE [--cod-log CSV]
"""
import argparse
import csv
import gzip
import ipaddress
import json
import os
from datetime import datetime, timezone

CONTINENT = {
    **{c: "NA" for c in "US CA MX".split()},
    **{c: "SA" for c in "BR CL AR CO PE".split()},
    **{c: "EU" for c in "GB IE FR DE NL BE ES IT PL SE FI CH AT DK NO PT".split()},
    **{c: "ME" for c in "IL QA SA AE BH".split()},
    **{c: "AS" for c in "JP KR SG HK TW IN ID TH MY".split()},
    **{c: "OC" for c in "AU NZ".split()},
    **{c: "AF" for c in "ZA".split()},
}

# Vultr: feed city -> (display city, lat, lon)
VULTR = {
    "Alexandria": ("Sydney", -33.9, 151.2), "Port Melbourne": ("Melbourne", -37.8, 144.9),
    "Osasco": ("São Paulo", -23.5, -46.8), "Toronto": ("Toronto", 43.7, -79.4),
    "Santiago": ("Santiago", -33.4, -70.6), "Frankfurt": ("Frankfurt", 50.1, 8.7),
    "Madrid": ("Madrid", 40.4, -3.7), "AUBERVILLIERS": ("Paris", 48.9, 2.4),
    "London": ("London", 51.5, -0.1), "Swinton": ("Manchester", 53.5, -2.3),
    "Rosh HaAyin": ("Tel Aviv", 32.1, 34.9), "Bangalore": ("Bangalore", 12.97, 77.6),
    "Mumbai": ("Mumbai", 19.1, 72.9), "Noida": ("Delhi", 28.5, 77.4),
    "Milan": ("Milan", 45.46, 9.19), "Osaka": ("Osaka", 34.7, 135.5),
    "Shinagawa-ku": ("Tokyo", 35.6, 139.7), "Seoul": ("Seoul", 37.57, 126.98),
    "Santiago de Queretaro": ("Querétaro", 20.6, -100.4), "Amsterdam": ("Amsterdam", 52.37, 4.9),
    "Warsaw": ("Warsaw", 52.23, 21.0), "Spanga": ("Stockholm", 59.4, 17.9),
    "Singapore": ("Singapore", 1.35, 103.8), "Atlanta": ("Atlanta", 33.75, -84.39),
    "Dallas": ("Dallas", 32.78, -96.8), "Eagan": ("Minneapolis", 44.8, -93.2),
    "Elk Grove Village": ("Chicago", 42.0, -87.97), "Honolulu": ("Honolulu", 21.3, -157.86),
    "Kansas City": ("Kansas City", 39.1, -94.6), "Kent": ("Seattle", 47.38, -122.23),
    "Los Angeles": ("Los Angeles", 34.05, -118.24), "Maryland Heights": ("St. Louis", 38.71, -90.44),
    "Miami": ("Miami", 25.76, -80.19), "Piscataway": ("New Jersey", 40.55, -74.46),
    "Santa Clara": ("Silicon Valley", 37.35, -121.95), "Springfield": ("Springfield", None, None),
    "Isando Gauteng": ("Johannesburg", -26.1, 28.2),
}

# Google Cloud scope -> (city, cc, lat, lon)
GCP = {
    "africa-south1": ("Johannesburg", "ZA", -26.2, 28.0), "asia-east1": ("Taiwan", "TW", 24.05, 120.5),
    "asia-east2": ("Hong Kong", "HK", 22.3, 114.2), "asia-northeast1": ("Tokyo", "JP", 35.7, 139.7),
    "asia-northeast2": ("Osaka", "JP", 34.7, 135.5), "asia-northeast3": ("Seoul", "KR", 37.57, 126.98),
    "asia-south1": ("Mumbai", "IN", 19.1, 72.9), "asia-south2": ("Delhi", "IN", 28.6, 77.2),
    "asia-southeast1": ("Singapore", "SG", 1.35, 103.8), "asia-southeast2": ("Jakarta", "ID", -6.2, 106.8),
    "asia-southeast3": ("Bangkok", "TH", 13.75, 100.5), "australia-southeast1": ("Sydney", "AU", -33.9, 151.2),
    "australia-southeast2": ("Melbourne", "AU", -37.8, 144.9), "europe-central2": ("Warsaw", "PL", 52.23, 21.0),
    "europe-north1": ("Finland", "FI", 60.57, 27.2), "europe-north2": ("Stockholm", "SE", 59.33, 18.06),
    "europe-southwest1": ("Madrid", "ES", 40.4, -3.7), "europe-west1": ("Belgium", "BE", 50.45, 3.82),
    "europe-west10": ("Berlin", "DE", 52.52, 13.4), "europe-west12": ("Turin", "IT", 45.07, 7.69),
    "europe-west15": ("Europe West 15", "", None, None), "europe-west2": ("London", "GB", 51.5, -0.1),
    "europe-west3": ("Frankfurt", "DE", 50.1, 8.7), "europe-west4": ("Netherlands", "NL", 53.44, 6.83),
    "europe-west6": ("Zurich", "CH", 47.37, 8.54), "europe-west8": ("Milan", "IT", 45.46, 9.19),
    "europe-west9": ("Paris", "FR", 48.86, 2.35), "me-central1": ("Doha", "QA", 25.29, 51.53),
    "me-central2": ("Dammam", "SA", 26.43, 50.1), "me-west1": ("Tel Aviv", "IL", 32.08, 34.78),
    "northamerica-northeast1": ("Montréal", "CA", 45.5, -73.57),
    "northamerica-northeast2": ("Toronto", "CA", 43.7, -79.4),
    "northamerica-south1": ("Querétaro", "MX", 20.6, -100.4),
    "southamerica-east1": ("São Paulo", "BR", -23.55, -46.63),
    "southamerica-west1": ("Santiago", "CL", -33.45, -70.67), "us-central1": ("Iowa", "US", 41.26, -95.86),
    "us-central2": ("US Central 2", "US", None, None), "us-east1": ("South Carolina", "US", 33.2, -80.0),
    "us-east4": ("Virginia", "US", 39.0, -77.5), "us-east5": ("Columbus", "US", 39.96, -83.0),
    "us-east7": ("US East 7", "US", None, None), "us-south1": ("Dallas", "US", 32.78, -96.8),
    "us-west1": ("Oregon", "US", 45.6, -121.2), "us-west2": ("Los Angeles", "US", 34.05, -118.24),
    "us-west3": ("Salt Lake City", "US", 40.76, -111.9), "us-west4": ("Las Vegas", "US", 36.17, -115.14),
    "us-west8": ("US West 8", "US", None, None),
}

# Azure region -> (city, cc, lat, lon)
AZURE = {
    "australiacentral": ("Canberra", "AU", -35.3, 149.1), "australiacentral2": ("Canberra 2", "AU", -35.3, 149.1),
    "australiaeast": ("Sydney", "AU", -33.9, 151.2), "australiasoutheast": ("Melbourne", "AU", -37.8, 144.9),
    "austriaeast": ("Vienna", "AT", 48.2, 16.37), "belgiumcentral": ("Brussels", "BE", 50.85, 4.35),
    "brazilne": ("Brazil Northeast", "BR", -3.7, -38.5), "brazilse": ("Rio de Janeiro", "BR", -22.9, -43.2),
    "brazilsouth": ("São Paulo", "BR", -22.9, -47.06), "canadacentral": ("Toronto", "CA", 43.7, -79.4),
    "canadaeast": ("Quebec City", "CA", 46.8, -71.2), "centralfrance": ("Paris", "FR", 48.86, 2.35),
    "centralindia": ("Pune", "IN", 18.5, 73.9), "centralus": ("Iowa", "US", 41.6, -93.6),
    "chilec": ("Santiago", "CL", -33.45, -70.67), "denmarkeast": ("Copenhagen", "DK", 55.68, 12.57),
    "eastasia": ("Hong Kong", "HK", 22.3, 114.2), "eastus": ("Virginia", "US", 39.0, -77.5),
    "eastus2": ("Virginia 2", "US", 36.67, -78.39), "eastus3": ("Atlanta", "US", 33.75, -84.39),
    "germanyn": ("Berlin", "DE", 52.52, 13.4), "germanywc": ("Frankfurt", "DE", 50.1, 8.7),
    "indiasouthcentral": ("Hyderabad", "IN", 17.4, 78.5), "indonesiacentral": ("Jakarta", "ID", -6.2, 106.8),
    "israelcentral": ("Tel Aviv", "IL", 32.08, 34.78), "israelnorthwest": ("Haifa", "IL", 32.8, 35.0),
    "italynorth": ("Milan", "IT", 45.46, 9.19), "japaneast": ("Tokyo", "JP", 35.7, 139.7),
    "japanwest": ("Osaka", "JP", 34.7, 135.5), "jioindiacentral": ("Nagpur", "IN", 21.1, 79.1),
    "jioindiawest": ("Jamnagar", "IN", 22.5, 70.06), "koreacentral": ("Seoul", "KR", 37.57, 126.98),
    "koreasouth": ("Busan", "KR", 35.18, 129.08), "malaysiasouth": ("Johor", "MY", 1.5, 103.7),
    "malaysiawest": ("Kuala Lumpur", "MY", 3.14, 101.69), "mexicocentral": ("Querétaro", "MX", 20.6, -100.4),
    "newzealandnorth": ("Auckland", "NZ", -36.85, 174.76), "northcentralus": ("Chicago", "US", 41.88, -87.63),
    "northeastus5": ("US Northeast 5", "US", None, None), "northeurope": ("Dublin", "IE", 53.35, -6.26),
    "northeurope2": ("North Europe 2", "", None, None), "norwaye": ("Oslo", "NO", 59.9, 10.75),
    "norwayw": ("Stavanger", "NO", 58.97, 5.73), "polandcentral": ("Warsaw", "PL", 52.23, 21.0),
    "qatarcentral": ("Doha", "QA", 25.29, 51.53), "saudiarabiaeast": ("Saudi Arabia East", "SA", 24.7, 46.7),
    "southafricanorth": ("Johannesburg", "ZA", -26.2, 28.0), "southafricawest": ("Cape Town", "ZA", -33.9, 18.4),
    "southcentralus": ("San Antonio", "US", 29.42, -98.49), "southcentralus2": ("Texas 2", "US", None, None),
    "southeastasia": ("Singapore", "SG", 1.35, 103.8), "southeastasia3": ("Southeast Asia 3", "", None, None),
    "southeastus": ("US Southeast", "US", None, None), "southeastus3": ("US Southeast 3", "US", None, None),
    "southeastus5": ("US Southeast 5", "US", None, None), "southfrance": ("Marseille", "FR", 43.3, 5.37),
    "southindia": ("Chennai", "IN", 13.08, 80.27), "southwestus": ("US Southwest", "US", None, None),
    "spaincentral": ("Madrid", "ES", 40.4, -3.7), "swedencentral": ("Gävle", "SE", 60.67, 17.14),
    "swedensouth": ("Malmö", "SE", 55.6, 13.0), "switzerlandn": ("Zurich", "CH", 47.37, 8.54),
    "switzerlandw": ("Geneva", "CH", 46.2, 6.14), "taiwannorth": ("Taipei", "TW", 25.03, 121.56),
    "taiwannorthwest": ("Taiwan Northwest", "TW", None, None), "uaecentral": ("Abu Dhabi", "AE", 24.45, 54.38),
    "uaenorth": ("Dubai", "AE", 25.2, 55.27), "uksouth": ("London", "GB", 51.5, -0.1),
    "ukwest": ("Cardiff", "GB", 51.48, -3.18), "westcentralus": ("Cheyenne", "US", 41.14, -104.8),
    "westeurope": ("Amsterdam", "NL", 52.37, 4.9), "westindia": ("Mumbai", "IN", 19.1, 72.9),
    "westus": ("San Jose", "US", 37.34, -121.89), "westus2": ("Washington State", "US", 47.23, -119.85),
    "westus3": ("Phoenix", "US", 33.45, -112.07),
}
AZURE_SKIP = {"centraluseuap", "eastus2euap", "usstagec", "usstagee"}
EU_FALLBACK = {"europe-west15", "northeurope2"}


def add(regions, key, provider, city, cc, lat, lon, prefix):
    r = regions.setdefault(key, {"key": key, "provider": provider, "city": city, "cc": cc,
                                 "continent": CONTINENT.get(cc, "EU" if key.split(":")[-1] in EU_FALLBACK else "AS" if not cc else "??"),
                                 "lat": lat, "lon": lon, "cod": False, "nets": []})
    r["nets"].append(prefix)


# Seen in live LobbyLock tests on 2026-12-23 (Finland 159-182 ms, Seoul 219-235 ms from the tester's location)
COD_SEEN_LIVE = ["gcp:europe-north1", "gcp:asia-northeast3"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--feeds", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--cod-log")
    a = ap.parse_args()
    regions = {}
    with open(os.path.join(a.feeds, "vultr.csv"), encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("#") or not line.strip():
                continue
            p = line.strip().split(",")
            try:
                n = ipaddress.ip_network(p[0], strict=False)
            except ValueError:
                continue
            if n.version != 4:
                continue
            city, lat, lon = VULTR.get(p[3], (p[3], None, None))
            add(regions, f"vultr:{p[1]}:{p[3]}", "Vultr", city, p[1], lat, lon, n)
    for p in json.load(open(os.path.join(a.feeds, "gcp.json"), encoding="utf-8"))["prefixes"]:
        if "ipv4Prefix" not in p or p.get("scope") == "global":
            continue
        s = p["scope"]
        city, cc, lat, lon = GCP.get(s, (s, "", None, None))
        add(regions, f"gcp:{s}", "Google Cloud", city, cc, lat, lon, ipaddress.ip_network(p["ipv4Prefix"]))
    for v in json.load(open(os.path.join(a.feeds, "az.json"), encoding="utf-8"))["values"]:
        name = v.get("name", "")
        if not name.startswith("AzureCloud."):
            continue
        reg = name.split(".", 1)[1]
        if reg in AZURE_SKIP:
            continue
        city, cc, lat, lon = AZURE.get(reg, (reg, "", None, None))
        for pfx in v["properties"]["addressPrefixes"]:
            n = ipaddress.ip_network(pfx, strict=False)
            if n.version == 4:
                add(regions, f"azure:{reg}", "Azure", city, cc, lat, lon, n)

    # Mark regions COD actually pinged (from a real capture log)
    if a.cod_log and os.path.exists(a.cod_log):
        index = sorted(((n, k) for k, r in regions.items() for n in r["nets"]), key=lambda x: -x[0].prefixlen)
        with open(a.cod_log, newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                ip = ipaddress.ip_address(row["ip"])
                for n, k in index:
                    if ip in n:
                        regions[k]["cod"] = True
                        break

    # Regions seen in later live tests (not in the capture log above)
    for k in COD_SEEN_LIVE:
        if k in regions:
            regions[k]["cod"] = True

    out = []
    for r in sorted(regions.values(), key=lambda r: r["key"]):
        nets = sorted(ipaddress.collapse_addresses(r.pop("nets")), key=lambda n: int(n.network_address))
        r["prefixes"] = [str(n) for n in nets]
        out.append(r)
    doc = {"generated": datetime.now(timezone.utc).strftime("%Y-%m-%d"), "regions": out}
    with gzip.open(a.out, "wt", encoding="utf-8") as fh:
        json.dump(doc, fh, separators=(",", ":"), ensure_ascii=False)
    unknown = [r["key"] for r in out if r["continent"] == "??"]
    print(f"regions={len(out)} cod={sum(r['cod'] for r in out)} prefixes={sum(len(r['prefixes']) for r in out)} "
          f"bytes={os.path.getsize(a.out)} unknown_continent={unknown}")


if __name__ == "__main__":
    main()
