from flask import Flask, request, jsonify, render_template
from urllib.parse import urlparse
import socket, ssl, ipaddress, re, requests
from datetime import datetime, timezone

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024

def normalize_domain(value):
    raw = (value or "").strip()
    if not raw or len(raw) > 2048:
        raise ValueError("Enter a valid website address.")
    candidate = raw if "://" in raw else "https://" + raw
    parsed = urlparse(candidate)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Only public HTTP or HTTPS website addresses are supported.")
    host = parsed.hostname.rstrip(".").lower()
    if not re.fullmatch(r"[a-z0-9.-]+", host) or "." not in host:
        raise ValueError("Enter a public domain name, not an IP address or local hostname.")
    if len(host) > 253 or ".." in host or host.startswith(".") or host.endswith("."):
        raise ValueError("The domain name is not valid.")
    try:
        ipaddress.ip_address(host)
        raise ValueError("Direct IP-address investigations are not supported.")
    except ValueError as exc:
        if str(exc) == "Direct IP-address investigations are not supported.":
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

@app.get("/")
def home():
    return render_template("index.html")

@app.get("/healthz")
def health():
    return jsonify(status="ok", service="Royal CyberTrace AI")

@app.post("/api/inspect")
def inspect_domain():
    payload = request.get_json(silent=True) or {}
    try:
        host = normalize_domain(payload.get("url"))
        addresses = public_addresses(host)
        result = {
            "domain": host,
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "dns": {"addresses": addresses, "status": "resolved" if addresses else "no records"},
            "registration": {"status": "not available"},
            "tls": {"status": "not checked"},
            "http": {"status": "not checked"},
            "scope": "Passive public-information checks only. No login, exploit, port scan, or private data access."
        }
        # RDAP is a public registration-data lookup. It may omit privacy-protected registrant details.
        try:
            response = requests.get(
                "https://rdap.org/domain/" + host,
                headers={"Accept": "application/rdap+json", "User-Agent": "RoyalCyberTraceAI/1.0"},
                timeout=8
            )
            if response.ok:
                data = response.json()
                events = data.get("events", [])
                result["registration"] = {
                    "status": "record found",
                    "registrar": next((e.get("name") for e in data.get("entities", []) if e.get("roles") and "registrar" in e.get("roles")), None),
                    "created": next((e.get("eventDate") for e in events if e.get("eventAction") == "registration"), None),
                    "updated": next((e.get("eventDate") for e in events if e.get("eventAction") == "last changed"), None),
                    "expires": next((e.get("eventDate") for e in events if e.get("eventAction") == "expiration"), None),
                    "nameservers": [n.get("ldhName") for n in data.get("nameservers", []) if n.get("ldhName")],
                    "notice": "Registrant identity may be hidden or redacted by the registrar."
                }
            else:
                result["registration"] = {"status": "No public RDAP record returned", "http_status": response.status_code}
        except Exception as exc:
            result["registration"] = {"status": "Lookup unavailable", "detail": str(exc)[:180]}
        # TLS certificate metadata only; connect to a previously checked public IP.
        if addresses:
            try:
                context = ssl.create_default_context()
                with socket.create_connection((addresses[0], 443), timeout=5) as raw:
                    with context.wrap_socket(raw, server_hostname=host) as secure:
                        cert = secure.getpeercert()
                        result["tls"] = {
                            "status": "certificate presented",
                            "version": secure.version(),
                            "subject": cert.get("subject"),
                            "issuer": cert.get("issuer"),
                            "valid_from": cert.get("notBefore"),
                            "valid_until": cert.get("notAfter")
                        }
            except Exception as exc:
                result["tls"] = {"status": "Could not verify HTTPS certificate", "detail": str(exc)[:180]}
        result["assessment"] = "Unverified"
        result["assessment_note"] = "Technical metadata is not proof of fraud or legitimacy. Corroborate with payment records, messages and official reports."
        return jsonify(result)
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    except socket.gaierror:
        return jsonify(error="The domain could not be resolved through public DNS."), 400
    except Exception:
        app.logger.exception("Domain investigation failed")
        return jsonify(error="The lookup could not be completed. Try again later."), 502

@app.post("/api/cert-transparency")
def certificate_transparency():
    payload = request.get_json(silent=True) or {}
    try:
        host = normalize_domain(payload.get("url"))
        # Public Certificate Transparency metadata only; no connection to the target.
        response = requests.get("https://crt.sh/", params={"q": "%." + host, "output": "json"},
                                headers={"User-Agent": "RoyalCyberTraceAI/1.1"}, timeout=12)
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
                       limitation="Certificate logs do not identify who controls a website or prove fraud.")
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    except Exception:
        app.logger.exception("Certificate transparency lookup failed")
        return jsonify(error="Certificate transparency lookup could not be completed."), 502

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
