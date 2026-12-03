#!/bin/bash
# IP reputation and infrastructure enrichment.

# Keep credentials out of tracing and pass only the keys this script uses.
set +x
key_file=${IPIR_API_KEY_FILE:-$HOME/Tools/apikeys.txt}
if [[ -z ${IPIR_API_KEY_FILE:-} && ! -r $key_file ]]; then
    key_file=/root/dev/ir/apikeys.txt
fi
if [[ -r $key_file ]]; then
    # shellcheck disable=SC1090
    source "$key_file"
fi
export ipinfoapi ipqapi ipapisisapi abuseapi vtapi vtapi2 otxapi kasperskyapi
export crowdsecapi threatfoxapi hybridapi shdapi SHODAN_API_KEY

exec python3 - "$0" "$@" <<'PY'
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from http.client import HTTPException
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


class SourceError(Exception):
    pass


class HTTPFailure(SourceError):
    def __init__(self, status):
        self.status = status
        reason = {401: "authentication rejected", 403: "access denied",
                  429: "rate limited"}.get(status)
        super().__init__(f"HTTP {status}" + (f" ({reason})" if reason else ""))


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        # Never forward a provider key to a redirected endpoint.
        return None


def request(url, *, headers=None, form=None, payload=None, text=False):
    request_headers = {"Accept": "application/json", "User-Agent": "ipir/1.0"}
    request_headers.update(headers or {})
    body = None
    if form is not None:
        body = urlencode(form).encode()
        request_headers["Content-Type"] = "application/x-www-form-urlencoded"
    if payload is not None:
        body = json.dumps(payload).encode()
        request_headers["Content-Type"] = "application/json"

    try:
        req = Request(url, data=body, headers=request_headers)
        with build_opener(NoRedirect).open(req, timeout=8) as response:
            data = response.read(16 * 1024 * 1024 + 1)
    except HTTPError as exc:
        exc.close()
        raise HTTPFailure(exc.code) from None
    except (HTTPException, OSError, URLError) as exc:
        # Some transport errors contain the full URL, including credentials.
        reason = getattr(exc, "reason", exc)
        if isinstance(reason, ConnectionRefusedError):
            raise SourceError("connection refused") from None
        if isinstance(reason, TimeoutError):
            raise SourceError("request timed out") from None
        raise SourceError("connection failed") from None
    if len(data) > 16 * 1024 * 1024:
        raise SourceError("response too large")
    try:
        return data.decode() if text else json.loads(data)
    except (ValueError, UnicodeError):
        raise SourceError("invalid response") from None


def key(name, alternate=None):
    value = os.getenv(name) or (os.getenv(alternate) if alternate else None)
    if not value:
        raise SourceError(f"missing credential ({name})")
    return value


def query(url, **params):
    return url + "?" + urlencode(params)


def metric(value, maximum=None):
    if type(value) is not int or value < 0 or (maximum is not None and value > maximum):
        raise SourceError("invalid metric")
    return value


@dataclass
class Finding:
    points: int = 0
    evidence: str = ""
    flags: tuple = ()
    country: str = ""
    network: str = ""
    hostnames: tuple = ()


def flags_from(data, fields):
    return tuple(label for field, label in fields.items() if data.get(field) is True)


def ipinfo(ip):
    result = request(f"https://ipinfo.io/{ip}/json",
                     headers={"Authorization": "Bearer " + key("ipinfoapi")})
    if ipaddress.ip_address(result["ip"]) != ipaddress.ip_address(ip):
        raise SourceError("address mismatch")
    return Finding(country=result.get("country", ""), network=result.get("org", ""))


def ipqualityscore(ip):
    token = quote(key("ipqapi"), safe="")
    url = query(f"https://www.ipqualityscore.com/api/json/ip/{token}/{ip}",
                strictness=1, allow_public_access_points="true", fast="true",
                lighter_penalties="true")
    result = request(url)
    if result.get("success") is not True:
        raise SourceError("provider rejected lookup")
    score = result["fraud_score"]
    if type(score) not in (int, float) or not 0 <= score <= 100:
        raise SourceError("invalid fraud score")
    flags = flags_from(result, {"active_vpn": "VPN", "active_tor": "Tor",
                                "proxy": "Proxy"})
    return Finding(round(score), f"IPQS {score:g}", flags)


def proxycheck(ip):
    result = request(query(f"https://proxycheck.io/v2/{ip}", vpn=1, asn=1))
    if result.get("status") not in {"ok", "warning"}:
        raise SourceError("provider rejected lookup")
    match = next((data for address, data in result.items()
                  if parse_ip(address) == ip), {})
    if match.get("proxy") not in {"yes", "no"}:
        raise SourceError("missing proxy status")
    flags = []
    if match["proxy"] == "yes":
        flags.append("Proxy")
    if match.get("type") == "VPN":
        flags.append("VPN")
    return Finding(flags=tuple(flags))


def ipapi(ip):
    result = request(query("https://api.ipapi.is/", q=ip, key=key("ipapisisapi")))
    if "error" in result or parse_ip(result["ip"]) != ip:
        raise SourceError("provider rejected lookup")
    flags = flags_from(result, {"is_vpn": "VPN", "is_datacenter": "DC"})
    return Finding(flags=flags)


def abuseipdb(ip):
    result = request(query("https://api.abuseipdb.com/api/v2/check", ipAddress=ip),
                     headers={"Key": key("abuseapi")})["data"]
    score = metric(result["abuseConfidenceScore"], 100)
    return Finding(score * 4, f"AbuseIPDB {score}%")


def virustotal(ip, token):
    try:
        result = request(f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                         headers={"x-apikey": token})
    except HTTPFailure as exc:
        if exc.status == 404:
            return Finding(evidence="VT unlisted")
        raise
    stats = result["data"]["attributes"]["last_analysis_stats"]
    score = metric(stats["malicious"])
    return Finding(score * 150, f"VT {score}")


def otx(ip):
    family = "IPv6" if ":" in ip else "IPv4"
    result = request(f"https://otx.alienvault.com/api/v1/indicators/{family}/{ip}/general",
                     headers={"X-OTX-API-KEY": key("otxapi")})
    count = metric(result["pulse_info"]["count"])
    return Finding(count * 50, f"OTX {count}")


def kaspersky(ip):
    url = query("https://opentip.kaspersky.com/api/v1/search/ip", request=ip)
    result = request(url, headers={"x-api-key": key("kasperskyapi")})
    zone = result["Zone"]
    return Finding({"Red": 500, "Orange": 200}.get(zone, 0), f"Kaspersky {zone}")


def crowdsec(ip):
    try:
        result = request(f"https://cti.api.crowdsec.net/v2/smoke/{ip}",
                         headers={"x-api-key": key("crowdsecapi")})
    except HTTPFailure as exc:
        if exc.status == 404:
            return Finding(evidence="CrowdSec unlisted")
        raise
    reputation = result["reputation"]
    return Finding(400 if reputation == "malicious" else 0, f"CrowdSec {reputation}")


def threatfox(ip):
    result = request("https://threatfox-api.abuse.ch/api/v1/",
                     headers={"Auth-Key": key("threatfoxapi")},
                     payload={"query": "search_ioc", "search_term": ip})
    status = result["query_status"]
    if status == "no_result":
        return Finding(evidence="ThreatFox 0")
    if status != "ok":
        raise SourceError("provider rejected lookup")
    # ThreatFox may return IP:port IOCs. Compare the host, including IPv6.
    hits = [metric(item["confidence_level"], 100) for item in result["data"]
            if parse_ip(item["ioc"]) == ip]
    score = max(hits, default=0)
    return Finding(score * 3, f"ThreatFox {score}%")


def hybrid(ip):
    result = request("https://hybrid-analysis.com/api/v2/search/terms",
                     headers={"api-key": key("hybridapi"), "User-Agent": "Falcon Sandbox"},
                     form={"host": ip})
    count = metric(result["count"])
    return Finding(count * 100, f"Hybrid {count}")


def urlhaus(ip):
    result = request("https://urlhaus-api.abuse.ch/v1/host/",
                     headers={"Auth-Key": key("threatfoxapi")}, form={"host": ip})
    status = result["query_status"]
    if status == "no_results":
        return Finding(evidence="URLhaus 0 online")
    if status != "ok":
        raise SourceError("provider rejected lookup")
    online = sum(row["url_status"] == "online" for row in result["urls"])
    return Finding(400 if online else 0, f"URLhaus {online} online")


def shodan(ip):
    try:
        result = request(query(f"https://api.shodan.io/shodan/host/{ip}",
                               key=key("shdapi", "SHODAN_API_KEY")))
    except HTTPFailure as exc:
        if exc.status == 404:
            return Finding(evidence="Shodan unlisted")
        raise
    if parse_ip(result["ip_str"]) != ip:
        raise SourceError("address mismatch")
    tags = {tag.lower() for tag in result.get("tags", [])}
    flags = tuple(label for tag, label in (("vpn", "VPN"), ("tor", "Tor")) if tag in tags)
    return Finding(flags=flags, country=result.get("country_code", ""),
                   network=result.get("org", ""), hostnames=tuple(result.get("hostnames", [])))


def azure(ip):
    result = request(query("https://www.azurespeed.com/api/ipAddress", ipOrDomain=ip))
    if not isinstance(result, list):
        raise SourceError("unexpected response")
    if any(ipaddress.ip_address(ip) in ipaddress.ip_network(row["ipAddressPrefix"])
           for row in result):
        return Finding(flags=("Azure",))
    return Finding()


def run_feed(name, url, ips):
    try:
        feed = request(url, text=True)
        members = set()
        for line in feed.splitlines():
            fields = line.strip().split()
            if fields and re.fullmatch(r"[a-fA-F0-9.:]+", fields[0]):
                address = parse_ip(fields[0])
                if address:
                    members.add(address)
        if not members:
            raise SourceError("empty or invalid feed")
    except SourceError as exc:
        return {ip: str(exc) for ip in ips}
    return {ip: Finding(500, name) if ip in members else Finding() for ip in ips}


def run_provider(name, lookup, ips):
    findings = {}
    vt_key = next_time = None
    for ip in ips:
        try:
            if name == "CrowdSec" and findings:
                # The enrichment endpoint can reject back-to-back requests.
                time.sleep(2)
            if name == "VirusTotal":
                vt_key = vt_key or key("vtapi", "vtapi2")
                if next_time is not None:
                    time.sleep(max(0, next_time - time.monotonic()))
                # Space lookups within the public limit of four per minute.
                next_time = time.monotonic() + 16
                try:
                    findings[ip] = lookup(ip, vt_key)
                except HTTPFailure as exc:
                    alternate = os.getenv("vtapi2")
                    if exc.status == 429 and alternate and alternate != vt_key:
                        vt_key = alternate
                        next_time = time.monotonic() + 16
                        findings[ip] = lookup(ip, vt_key)
                    else:
                        raise
            else:
                findings[ip] = lookup(ip)
        except SourceError as exc:
            findings[ip] = str(exc)
            # Back off for this run when the provider rejects further requests.
            if isinstance(exc, HTTPFailure) and exc.status in {401, 403, 429}:
                return {address: findings.get(address, str(exc)) for address in ips}
        except (AttributeError, KeyError, TypeError, ValueError):
            findings[ip] = "unexpected response"
    return findings


PROVIDERS = {
    "IPinfo": ipinfo, "IPQualityScore": ipqualityscore, "ProxyCheck": proxycheck,
    "ipapi.is": ipapi, "AbuseIPDB": abuseipdb, "VirusTotal": virustotal, "OTX": otx,
    "Kaspersky": kaspersky, "CrowdSec": crowdsec, "ThreatFox": threatfox,
    "Hybrid Analysis": hybrid, "URLhaus": urlhaus, "Shodan": shodan, "AzureSpeed": azure,
}
FEEDS = {
    "IPsum": "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
    "Binary Defense": "https://binarydefense.com/banlist.txt",
}
REPUTATION = {"AbuseIPDB", "VirusTotal", "OTX", "Kaspersky", "CrowdSec", "ThreatFox",
              "Hybrid Analysis", "URLhaus", "IPsum", "Binary Defense", "IPQualityScore"}


def parse_ip(value, allow_port=True):
    try:
        if "%" in value:
            return None
        address = ipaddress.ip_address(value)
        return str(getattr(address, "ipv4_mapped", None) or address)
    except ValueError:
        if allow_port:
            match = re.fullmatch(r"(\d+\.\d+\.\d+\.\d+):\d+", value)
            if match:
                return parse_ip(match[1], allow_port=False)
        return None


def resolve(target):
    target = target.strip()
    address = parse_ip(target.strip("[]"))
    if address:
        return address
    if re.fullmatch(r"[\d.]+", target):
        raise ValueError(f"Invalid IP address: {target}")
    host = urlsplit(target if "://" in target else "//" + target).hostname
    address = parse_ip(host) if host else None
    if address:
        return address
    if not host or not re.fullmatch(r"[a-zA-Z0-9_.-]+", host):
        raise ValueError(f"Invalid IP, hostname or URL: {target}")
    addresses = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return next((row[4][0] for row in addresses if row[0] == socket.AF_INET), addresses[0][4][0])


def read_list(path):
    addresses = {}
    with open(path, encoding="utf-8-sig") as source:
        for line in source:
            line = line.partition("#")[0]
            for token in re.findall(r"[\w.:%-]+", line):
                address = parse_ip(token[:-1] if token.endswith(".") else token)
                if address:
                    addresses[address] = None
    return list(addresses)


def public(ip):
    address = ipaddress.ip_address(ip)
    return address.is_global and not address.is_multicast


def clean(value):
    return "".join(char for char in str(value or "") if char.isprintable())


def color(value, code):
    if sys.stdout.isatty() and "NO_COLOR" not in os.environ and os.getenv("TERM") != "dumb":
        return f"\033[{code}m{value}\033[0m"
    return value


@dataclass
class Report:
    ip: str
    results: dict = field(default_factory=dict)

    @property
    def score(self):
        return sum(item.points for item in self.results.values() if isinstance(item, Finding))

    def render(self, width, verbose, single):
        if not self.results:
            print(f"{self.ip:<{width}} {'—':>5}  Non-public IP")
            return
        findings = [item for item in self.results.values() if isinstance(item, Finding)]
        coverage = f"{len(findings)}/{len(self.results)}"
        reputation = {name for name in REPUTATION
                      if isinstance(self.results.get(name), Finding)}
        if self.score >= 600:
            state, tone = "High signals", "1;31"
        elif self.score >= 200:
            state, tone = "Elevated", "1;33"
        elif self.score:
            state, tone = "Low signals", "33"
        elif reputation == REPUTATION:
            state, tone = "No hits", "32"
        else:
            state, tone = "Inconclusive", "33"
        shown_score = str(self.score) if reputation else "—"
        country = next((clean(item.country) for item in findings if item.country), "—")
        network = next((clean(item.network) for item in findings if item.network), "")
        flags = ", ".join(sorted({flag for item in findings for flag in item.flags}))
        context = " · ".join(filter(None, (country, network, flags)))
        print(f"{self.ip:<{width}} {shown_score:>5}  {color(f'{state:<13}', tone)} "
              f"{coverage:>7}  {color(context, '36')}")
        evidence = [clean(item.evidence) for item in findings
                    if item.evidence and (item.points or verbose)]
        if evidence:
            print("  " + " · ".join(evidence))
        hosts = next((item.hostnames for item in findings if item.hostnames), ())
        if hosts and (verbose or single):
            print("  Shodan hostnames " + ", ".join(clean(host) for host in hosts))


def main():
    parser = argparse.ArgumentParser(prog=Path(sys.argv[1]).name,
                                     description="Enrich IPs with reputation and infrastructure data.")
    parser.add_argument("target", nargs="?", help="IP address, hostname, URL or file hash")
    parser.add_argument("-l", "--list", metavar="FILE", help="read IPv4 and IPv6 addresses from a file")
    parser.add_argument("-v", "--verbose", action="store_true", help="include zero-hit results and hostnames")
    args = parser.parse_args(sys.argv[2:])
    if args.target is None and args.list is None:
        parser.print_help()
        return 0
    if args.target is not None and args.list is not None:
        parser.error("provide a target or -l FILE")
    if args.target and re.fullmatch(r"(?:[\da-fA-F]{32}|[\da-fA-F]{40}|[\da-fA-F]{64})", args.target):
        script = Path(sys.argv[1]).resolve().with_name("mal.sh")
        if script.is_file():
            os.execv("/bin/bash", ["bash", str(script), args.target])
        parser.error("mal.sh is missing")
    try:
        ips = read_list(args.list) if args.list is not None else [resolve(args.target)]
    except (OSError, ValueError) as exc:
        parser.error(clean(exc))
    if not ips:
        parser.error("list contains no valid IP addresses")

    reports = {ip: Report(ip) for ip in ips}
    public_ips = [ip for ip in ips if public(ip)]
    if public_ips:
        if args.list and sys.stderr.isatty():
            print(f"Looking up {len(public_ips)} public IPs. VirusTotal requests are paced.",
                  file=sys.stderr)
        results = {}
        with ThreadPoolExecutor(max_workers=8) as pool:
            jobs = {pool.submit(run_provider, name, lookup, public_ips): name
                    for name, lookup in PROVIDERS.items()}
            jobs.update({pool.submit(run_feed, name, url, public_ips): name
                         for name, url in FEEDS.items()})
            for job in as_completed(jobs):
                results[jobs[job]] = job.result()
        for ip in public_ips:
            reports[ip].results = {name: results[name][ip]
                                   for name in (*PROVIDERS, *FEEDS)}

    width = max(15, max(map(len, ips)))
    header = f"{'IP address':<{width}} {'Score':>5}  {'Assessment':<13} {'Sources':>7}  Network"
    print(color(header, "1;36"))
    for report in sorted(reports.values(), key=lambda item: -item.score):
        report.render(width, args.verbose, args.list is None)

    missing = {}
    for report in reports.values():
        for name, item in report.results.items():
            if isinstance(item, str):
                missing.setdefault((name, item), []).append(report.ip)
    if missing:
        print(color("Source gaps", "1;33"))
        for (name, reason), affected in missing.items():
            scope = f" ({len(affected)}/{len(public_ips)} IPs)" if args.list else ""
            detail = f" [{', '.join(affected)}]" if args.verbose and args.list else ""
            print(f"  {name}: {reason}{scope}{detail}")
    return int(bool(public_ips) and not any(
        isinstance(result, Finding) for report in reports.values() for result in report.results.values()
    ))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
PY
