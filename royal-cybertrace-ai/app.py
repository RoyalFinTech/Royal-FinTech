from flask import Flask, request, jsonify, render_template
from urllib.parse import urlparse
import socket, ssl, ipaddress, re, requests
from datetime import datetime, timezone
from fraud_signals import assess_brand_lookalike
from concurrent.futures import ThreadPoolExecutor

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
UA = {"User-Agent": "RoyalCyberTraceAI/1.2 (+public passive security research)"}
DNS_TYPES = {"A": 1, "AAAA": 28, "CNAME": 5, "MX": 15, "NS": 2, "TXT": 16, "CAA": 257, "SOA": 6, "DS": 43}

def normalize_domain(value):
    raw = (value or "").strip()
    if not raw or len(raw) > 2048:
        raise ValueError("Enter a valid website address.")
    parsed = urlparse(raw if "://" in raw else "https://" + raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Only public HTTP or HTTPS website addresses are supported.")
    try:
        host = parsed.hostname.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise ValueError("The domain name could not be converted to a valid international domain.")
    if not re.fullmatch(r"[a-z0-9.-]+", host) or "." not in host or len(host) > 253 or ".." in host or host.startswith(".") or host.endswith("."):
        raise ValueError("Enter a valid public domain name.")
    try:
        ipaddress.ip_address(host)
        raise ValueError("Enter a domain name, not a direct IP address.")
    except ValueError as exc:
        if "direct IP" in str(exc):
            raise
    return host

def public_addresses(host):
    found = set()
    for item in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM):
        address = item[4][0].split("%")[0]
        ip = ipaddress.ip_address(address)
        if not ip.is_global:
            raise ValueError("The domain resolves to a non-public network address. Lookup stopped for safety.")
        found.add(address)
    return sorted(found)

def doh_records(host, record_type):
    errors = []
    for endpoint, headers in [
        ("https://cloudflare-dns.com/dns-query", {"Accept": "application/dns-json", **UA}),
        ("https://dns.google/resolve", UA)
    ]:
        try:
            r = requests.get(endpoint, params={"name": host, "type": record_type}, headers=headers, timeout=4)
            r.raise_for_status()
            data = r.json()
            status = data.get("Status")
            answers = [{"name": x.get("name"), "type": x.get("type"), "ttl": x.get("TTL"), "data": x.get("data")} for x in data.get("Answer", [])]
            return {"status": "records found" if answers else ("no records at this name" if status == 0 else "DNS response returned no answer"),
                    "dns_status": status, "dnssec_authenticated": bool(data.get("AD", False)),
                    "answers": answers[:30], "resolver": "Cloudflare DNS over HTTPS" if "cloudflare" in endpoint else "Google Public DNS"}
        except Exception as exc:
            errors.append(str(exc)[:100])
    return {"status": "lookup unavailable", "answers": [], "detail": "; ".join(errors)}

def rdap_domain(host):
    # Use IANA's authoritative RDAP bootstrap to locate the registry for the TLD.
    try:
        boot = requests.get("https://data.iana.org/rdap/dns.json", headers=UA, timeout=8)
        boot.raise_for_status()
        tld = host.rsplit(".", 1)[-1]
        services = boot.json().get("services", [])
        bases = []
        for service in services:
            if len(service) >= 2 and any(tld in [str(x).lower().lstrip(".") for x in service[0]]):
                bases.extend(service[1])
        for base in bases + ["https://rdap.org"]:
            try:
                response = requests.get(base.rstrip("/") + "/domain/" + host,
                    headers={"Accept": "application/rdap+json", **UA}, timeout=8)
                if response.ok:
                    return response.json(), base
            except Exception:
                continue
    except Exception:
        pass
    return None, None

def entity_name(entities, role):
    for entity in entities or []:
        if role in (entity.get("roles") or []):
            vcard = entity.get("vcardArray") or []
            if len(vcard) > 1:
                for item in vcard[1]:
                    if item and item[0] in ("fn", "org") and len(item) > 3:
                        return item[3] if isinstance(item[3], str) else " ".join(item[3])
            return entity.get("handle")
    return None

def email_security_checks(host, dns):
    txt = [str(a.get('data', '')).strip('"') for a in (dns.get('TXT', {}).get('answers', []) or [])]
    dmarc_data = doh_records('_dmarc.' + host, 'TXT')
    dmarc_txt = [str(a.get('data', '')).strip('"') for a in (dmarc_data.get('answers', []) or [])]
    spf = next((x for x in txt if x.lower().startswith('v=spf1')), None)
    dmarc = next((x for x in dmarc_txt if x.lower().startswith('v=dmarc1')), None)
    caa = dns.get('CAA', {}).get('answers', []) or []
    ds = dns.get('DS', {}).get('answers', []) or []
    return {'SPF': {'status': 'published' if spf else 'not found', 'detail': spf or 'No SPF TXT policy returned at the domain apex.'},
            'DMARC': {'status': 'published' if dmarc else 'not found', 'detail': dmarc or 'No DMARC policy returned at _dmarc.' + host},
            'CAA': {'status': 'published' if caa else 'not found', 'detail': '; '.join(str(x.get('data')) for x in caa) or 'No CAA record returned.'},
            'DNSSEC': {'status': 'DS record found' if ds else 'no DS record returned', 'detail': 'DS records are one signal of DNSSEC delegation; resolver validation is separate.'}}
def inspect_tls(host, addresses):
    if not addresses:
        return {"status": "not checked", "reason": "No public IP address was resolved."}
    try:
        context = ssl.create_default_context()
        with socket.create_connection((addresses[0], 443), timeout=6) as raw:
            with context.wrap_socket(raw, server_hostname=host) as secure:
                cert = secure.getpeercert()
                def flatten(items):
                    out = []
                    for group in items or []:
                        for pair in group:
                            if len(pair) == 2:
                                out.append({pair[0]: pair[1]})
                    return out
                return {"status": "certificate verified", "version": secure.version(),
                        "subject": flatten(cert.get("subject")), "issuer": flatten(cert.get("issuer")),
                        "subject_alt_names": [{"type": a, "name": b} for a, b in cert.get("subjectAltName", [])[:40]],
                        "valid_from": cert.get("notBefore"), "valid_until": cert.get("notAfter")}
    except Exception as exc:
        return {"status": "TLS check failed or certificate not trusted", "detail": str(exc)[:180]}

@app.get("/")
def home():
    return render_template("index.html")

@app.get("/healthz")
def health():
    return jsonify(status="ok", service="Royal CyberTrace AI", version="1.2")

@app.post("/api/inspect")
def inspect_domain():
    payload = request.get_json(silent=True) or {}
    try:
        host = normalize_domain(payload.get("url"))
        # Collect records independently: a missing MX/TXT/etc. record is normal for many domains.
        with ThreadPoolExecutor(max_workers=10) as pool:
            dns_futures = {record_type: pool.submit(doh_records, host, record_type) for record_type in DNS_TYPES}
            dns = {record_type: future.result() for record_type, future in dns_futures.items()}
        addresses = sorted({a.get("data", "").strip('"') for typ in ("A", "AAAA") for a in dns[typ]["answers"] if a.get("data")})
        # Cross-check with the operating system resolver, but do not fail the whole report if it differs.
        try:
            system_addresses = public_addresses(host)
            for ip in system_addresses:
                if ip not in addresses:
                    addresses.append(ip)
        except Exception:
            pass
        registration_data, rdap_source = rdap_domain(host)
        if registration_data:
            events = registration_data.get("events", [])
            registration = {"status": "registry record found", "source": rdap_source,
                "registrar": entity_name(registration_data.get("entities"), "registrar"),
                "created": next((e.get("eventDate") for e in events if e.get("eventAction") == "registration"), None),
                "updated": next((e.get("eventDate") for e in events if e.get("eventAction") == "last changed"), None),
                "expires": next((e.get("eventDate") for e in events if e.get("eventAction") == "expiration"), None),
                "nameservers": [n.get("ldhName") for n in registration_data.get("nameservers", []) if n.get("ldhName")],
                "status_codes": registration_data.get("status", []),
                "notice": "Registrant contact details may be privacy-protected or redacted."}
        else:
            registration = {"status": "No registry response found from RDAP bootstrap or fallback",
                "source": "IANA RDAP bootstrap + RDAP fallback",
                "notice": "This is not proof the domain is unregistered. Some registries limit or delay public RDAP responses."}
        tls = inspect_tls(host, addresses)
        # Public IP registration/ASN ownership records, not the identity of a person operating the site.
        def lookup_ip_network(ip):
            try:
                r = requests.get('https://rdap.org/ip/' + ip, headers={'Accept': 'application/rdap+json', **UA}, timeout=5)
                if r.ok:
                    obj = r.json()
                    return {'ip': ip, 'name': obj.get('name'), 'handle': obj.get('handle'), 'start_address': obj.get('startAddress'), 'end_address': obj.get('endAddress'), 'country': obj.get('country'), 'type': obj.get('type'), 'entities': [{'handle': e.get('handle'), 'roles': e.get('roles')} for e in obj.get('entities', [])[:10]], 'source': 'Public IP RDAP'}
                return {'ip': ip, 'status': 'network RDAP unavailable'}
            except Exception:
                return {'ip': ip, 'status': 'network RDAP lookup failed'}
        with ThreadPoolExecutor(max_workers=5) as pool:
            ip_networks = list(pool.map(lookup_ip_network, addresses[:5]))
        result = {"domain": host, "checked_at": datetime.now(timezone.utc).isoformat(),
            "dns": {"addresses": addresses, "status": "resolved" if addresses else "no address records"},
            "dns_records": dns, "registration": registration, "tls": tls, "ip_networks": ip_networks, "email_security": email_security_checks(host, dns),
            "sources": ["Cloudflare DNS over HTTPS", "Google Public DNS fallback", "IANA RDAP bootstrap", "Public IP RDAP", "TLS handshake"],
            "assessment": "Unverified",
            "assessment_note": "These are public technical observations, not proof of fraud, ownership or identity. A missing record can be normal or caused by registry/resolver limitations. Preserve payment receipts and request beneficiary information through Wave and law enforcement.",
            "scope": "Passive public-information checks only. No login, exploit, port scan, private camera access or private data access."}
        return jsonify(result)
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    except Exception:
        app.logger.exception("Domain investigation failed")
        return jsonify(error="The lookup could not be completed. Try again later."), 502

@app.post("/api/web-posture")
def web_posture():
    payload = request.get_json(silent=True) or {}
    try:
        host = normalize_domain(payload.get("url"))
        # Resolve first and refuse private, loopback, link-local and reserved destinations.
        addresses = public_addresses(host)
        if not addresses:
            return jsonify(error="The domain did not resolve to a public IP address."), 400
        scheme = str(payload.get("scheme") or "https").lower()
        if scheme not in ("http", "https"):
            return jsonify(error="Choose HTTP or HTTPS."), 400
        target = scheme + "://" + host + "/"
        # HEAD only, no redirects, no cookies, no credentials and no crawling.
        response = requests.head(target, headers=UA, timeout=8, allow_redirects=False,
                                 verify=True)
        headers = {k.lower(): v for k, v in response.headers.items()}
        checks = []
        def check(name, key, guidance, good=None):
            value = headers.get(key)
            checks.append({"control": name, "status": "present" if value else "missing",
                           "observed": (value[:500] if value else None), "guidance": guidance})
        check("Strict-Transport-Security", "strict-transport-security",
              "For HTTPS sites, configure HSTS after confirming all subdomains support HTTPS.")
        check("Content-Security-Policy", "content-security-policy",
              "Define a restrictive CSP to reduce script injection and content-loading risks.")
        check("X-Content-Type-Options", "x-content-type-options",
              "Set nosniff to reduce MIME-type confusion.")
        check("Referrer-Policy", "referrer-policy",
              "Choose a privacy-preserving referrer policy.")
        check("Permissions-Policy", "permissions-policy",
              "Restrict browser features to those the site actually needs.")
        check("Frame protection", "x-frame-options",
              "Use frame-ancestors in CSP or X-Frame-Options to mitigate clickjacking.")
        cookies = response.headers.get("Set-Cookie", "")
        cookie_flags = []
        if cookies:
            low = cookies.lower()
            for flag in ("secure", "httponly", "samesite"):
                cookie_flags.append({"attribute": flag, "present": (flag in low)})
        return jsonify(domain=host, checked_at=datetime.now(timezone.utc).isoformat(),
            url=target, http_status=response.status_code, server_header=headers.get("server"),
            powered_by=headers.get("x-powered-by"), redirect_not_followed=response.is_redirect,
            security_headers=checks, set_cookie_observed=bool(cookies),
            cookie_attributes=cookie_flags,
            cors=headers.get("access-control-allow-origin"),
            source="Single public HTTP HEAD response",
            limitation="This is a lightweight, unauthenticated configuration review. Missing headers are not proof of a vulnerability. HEAD responses may differ from application pages; no crawling, payloads, login attempts, port scans or exploitation are performed.")
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    except requests.RequestException:
        return jsonify(error="The public website did not return a usable HTTPS/HTTP header response. Check its availability and try again."), 502
    except Exception:
        app.logger.exception("Web posture check failed")
        return jsonify(error="The web security posture check could not be completed."), 502

@app.post("/api/ip-intel")
def ip_intelligence():
    payload = request.get_json(silent=True) or {}
    raw = str(payload.get("ip") or "").strip()
    try:
        address = ipaddress.ip_address(raw)
        if not address.is_global:
            return jsonify(error="Only globally routable public IP addresses can be checked."), 400
        response = requests.get("https://rdap.org/ip/" + str(address),
            headers={"Accept": "application/rdap+json", **UA}, timeout=10)
        if not response.ok:
            return jsonify(error="The public IP registration service did not return a record."), 502
        obj = response.json()
        reverse = None
        try:
            reverse = socket.gethostbyaddr(str(address))[0]
        except Exception:
            pass
        entities = []
        for entity in (obj.get("entities") or [])[:15]:
            entities.append({"handle": entity.get("handle"), "roles": entity.get("roles")})
        return jsonify(ip=str(address), checked_at=datetime.now(timezone.utc).isoformat(),
            network_name=obj.get("name"), handle=obj.get("handle"),
            start_address=obj.get("startAddress"), end_address=obj.get("endAddress"),
            country=obj.get("country"), network_type=obj.get("type"),
            registration_events=obj.get("events", [])[:10], entities=entities,
            reverse_dns=reverse, source="Public RDAP and reverse DNS",
            limitation="Network registration identifies an allocation holder or service provider, not the individual operating a website or device. Reverse DNS is operator-controlled and may be absent or generic.")
    except ValueError:
        return jsonify(error="Enter a valid public IPv4 or IPv6 address."), 400
    except Exception:
        app.logger.exception("IP intelligence lookup failed")
        return jsonify(error="The public IP intelligence lookup could not be completed."), 502

@app.post("/api/cert-transparency")
def certificate_transparency():
    payload = request.get_json(silent=True) or {}
    try:
        host = normalize_domain(payload.get("url"))
        response = requests.get("https://crt.sh/", params={"q": "%." + host, "output": "json"},
                                headers=UA, timeout=12)
        if not response.ok:
            return jsonify(error="Public certificate transparency service is temporarily unavailable."), 502
        rows = response.json()
        records = {}
        for row in rows[:500]:
            key = (row.get("id"), row.get("name_value"), row.get("not_before"), row.get("not_after"))
            records[key] = {"id": row.get("id"), "names": row.get("name_value"),
                            "issuer": row.get("issuer_name"), "valid_from": row.get("not_before"),
                            "valid_until": row.get("not_after")}
        return jsonify(domain=host, checked_at=datetime.now(timezone.utc).isoformat(),
                       source="crt.sh public Certificate Transparency logs", total_records=len(rows),
                       certificates=list(records.values())[:100],
                       limitation="Certificate logs can reveal hostnames and certificate history, but do not identify who controls a website or prove fraud.")
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    except Exception:
        app.logger.exception("Certificate transparency lookup failed")
        return jsonify(error="Certificate transparency lookup could not be completed."), 502


@app.post("/api/brand-lookalike")
def brand_lookalike():
    payload = request.get_json(silent=True) or {}
    try:
        result = assess_brand_lookalike(payload.get("brand"), payload.get("domain"))
        result["checked_at"] = datetime.now(timezone.utc).isoformat()
        result["source"] = "Local string-pattern comparison; no external scan performed"
        return jsonify(result)
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    except Exception:
        app.logger.exception("Brand lookalike assessment failed")
        return jsonify(error="The brand lookalike review could not be completed."), 500


@app.get("/api/security-testing/status")
def security_testing_status():
    from zap_security import integration_status
    return jsonify(integration_status())

@app.post("/api/security-testing/start")
def security_testing_start():
    from zap_security import start_passive_assessment, ZapConfigurationError, TargetScopeError, operator_token_valid
    payload=request.get_json(silent=True) or {}
    if not operator_token_valid(request.headers.get("X-CyberTrace-Operator-Token")):
        return jsonify(error="Operator access token is missing or invalid."), 401
    if payload.get("authorised") is not True or not str(payload.get("authorisation_reference") or "").strip():
        return jsonify(error="Confirm written permission and provide its reference before starting an assessment."),403
    try:
        result=start_passive_assessment(payload.get("url"))
        result["authorisation_reference"]=" ".join(str(payload.get("authorisation_reference")).split())[:120]
        app.logger.info("ZAP passive assessment started: scan_id=%s host=%s authorisation_reference=%s",result["scan_id"],result["host"],result["authorisation_reference"])
        return jsonify(result),202
    except TargetScopeError as exc: return jsonify(error=str(exc)),400
    except ZapConfigurationError as exc: return jsonify(error=str(exc)),503

@app.post("/api/security-testing/status")
def security_testing_scan_status():
    from zap_security import assessment_status, ZapConfigurationError, TargetScopeError, operator_token_valid
    if not operator_token_valid(request.headers.get("X-CyberTrace-Operator-Token")):
        return jsonify(error="Operator access token is missing or invalid."), 401
    payload=request.get_json(silent=True) or {}
    try: return jsonify(assessment_status(payload.get("scan_id"),payload.get("url")))
    except TargetScopeError as exc: return jsonify(error=str(exc)),400
    except ZapConfigurationError as exc: return jsonify(error=str(exc)),503

@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
    return response

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=10000)
