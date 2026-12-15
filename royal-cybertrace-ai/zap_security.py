"""Scoped OWASP ZAP passive assessment adapter."""
import ipaddress,os,socket,hmac
from datetime import datetime,timezone
from urllib.parse import urlparse,urlunparse
import requests
class ZapConfigurationError(RuntimeError): pass
class TargetScopeError(ValueError): pass
def _allowed_hosts(): return {x.strip().lower().rstrip(".") for x in os.getenv("ZAP_ALLOWED_TARGETS","").split(",") if x.strip()}
def _zap_config():
 base=os.getenv("ZAP_API_URL","").strip().rstrip("/");key=os.getenv("ZAP_API_KEY","").strip()
 if not base or not key: raise ZapConfigurationError("OWASP ZAP is not configured. Set ZAP_API_URL and ZAP_API_KEY on the server.")
 p=urlparse(base)
 if p.scheme not in ("http","https") or not p.hostname or p.username or p.password or p.query or p.fragment: raise ZapConfigurationError("ZAP_API_URL must be a valid HTTP(S) base URL without credentials or query parameters.")
 return base,key
def operator_token_configured(): return bool(os.getenv("ZAP_OPERATOR_TOKEN", "").strip())
def operator_token_valid(candidate):
 expected=os.getenv("ZAP_OPERATOR_TOKEN","").strip()
 return bool(expected and candidate and hmac.compare_digest(expected,str(candidate)))
def integration_status():
 try:
  base,_=_zap_config()
  return {"configured":True,"endpoint":urlparse(base).hostname,"allowed_target_count":len(_allowed_hosts()),"active_scanning":False,"operator_access_ready":operator_token_configured(),"mode":"Passive spider + passive findings only","message":"ZAP configuration detected. Operator token configured." if operator_token_configured() else "ZAP is configured, but ZAP_OPERATOR_TOKEN is missing; scan actions are locked."}
 except ZapConfigurationError as e: return {"configured":False,"endpoint":None,"allowed_target_count":len(_allowed_hosts()),"active_scanning":False,"operator_access_ready":operator_token_configured(),"mode":"Unavailable","message":str(e)}
def validate_target(raw_url):
 raw=str(raw_url or "").strip()
 if not raw or len(raw)>2048: raise TargetScopeError("Enter a valid target URL.")
 p=urlparse(raw)
 if p.scheme not in ("https","http") or not p.hostname: raise TargetScopeError("Use a complete HTTP or HTTPS URL.")
 if p.username or p.password or p.fragment: raise TargetScopeError("Credentials and URL fragments are not accepted.")
 if p.port not in (None,80,443): raise TargetScopeError("Only standard HTTP and HTTPS ports are allowed.")
 try: host=p.hostname.rstrip(".").encode("idna").decode("ascii").lower()
 except UnicodeError as e: raise TargetScopeError("The target hostname is invalid.") from e
 if host not in _allowed_hosts(): raise TargetScopeError("This hostname is not on the server's approved ZAP target list.")
 try: addresses={ipaddress.ip_address(x[4][0].split("%")[0]) for x in socket.getaddrinfo(host,None,type=socket.SOCK_STREAM)}
 except OSError as e: raise TargetScopeError("The approved hostname could not be resolved.") from e
 if not addresses or any(not a.is_global for a in addresses): raise TargetScopeError("The target must resolve exclusively to globally routable public addresses.")
 return {"url":urlunparse((p.scheme,host,p.path or "/","",p.query,"")),"host":host,"resolved_addresses":sorted(str(a) for a in addresses)}
def _zap_get(component,kind,operation,params=None):
 base,key=_zap_config();payload=dict(params or {});payload["apikey"]=key
 try:
  r=requests.get(f"{base}/JSON/{component}/{kind}/{operation}/",params=payload,timeout=(3,12),verify=True);r.raise_for_status();data=r.json()
 except requests.RequestException as e: raise ZapConfigurationError("Could not reach the configured OWASP ZAP service.") from e
 except ValueError as e: raise ZapConfigurationError("OWASP ZAP returned an unreadable response.") from e
 if isinstance(data,dict) and data.get("code") not in (None,"200"): raise ZapConfigurationError(str(data.get("message") or "OWASP ZAP rejected the request."))
 return data
def start_passive_assessment(target_url):
 t=validate_target(target_url);d=_zap_get("spider","action","scan",{"url":t["url"],"maxChildren":100,"recurse":"true","subtreeOnly":"true"});sid=str(d.get("scan",""))
 if not sid.isdigit(): raise ZapConfigurationError("OWASP ZAP did not return a valid spider scan identifier.")
 return {"scan_id":sid,"target":t["url"],"host":t["host"],"resolved_addresses":t["resolved_addresses"],"status":"running","mode":"Passive spider + passive findings only","started_at":datetime.now(timezone.utc).isoformat(),"notice":"The crawl requests public pages on the approved host. No active vulnerability payloads are sent."}
def assessment_status(scan_id,target_url):
 if not str(scan_id).isdigit(): raise TargetScopeError("Invalid assessment identifier.")
 t=validate_target(target_url);sp=_zap_get("spider","view","status",{"scanId":str(scan_id)});progress=int(sp.get("status",0));q=_zap_get("pscan","view","recordsToScan");remaining=int(q.get("recordsToScan",0));done=progress>=100 and remaining<=0;alerts=[]
 if done:
  data=_zap_get("core","view","alerts",{"baseurl":t["url"],"start":0,"count":500})
  for a in data.get("alerts",[])[:500]:
   alerts.append({"name":str(a.get("name","Unclassified observation"))[:240],"risk":str(a.get("risk","Informational"))[:40],"confidence":str(a.get("confidence","Unknown"))[:40],"url":str(a.get("url",""))[:2048],"method":str(a.get("method",""))[:16],"evidence":str(a.get("evidence",""))[:1200],"description":str(a.get("description",""))[:3000],"solution":str(a.get("solution",""))[:3000],"reference":str(a.get("reference",""))[:1500],"cweid":str(a.get("cweid",""))[:20],"source":"OWASP ZAP passive scanner"})
 return {"scan_id":str(scan_id),"target":t["url"],"spider_progress":progress,"passive_records_remaining":remaining,"status":"completed" if done else "running","active_scanning":False,"alerts":alerts,"alert_count":len(alerts),"checked_at":datetime.now(timezone.utc).isoformat(),"limitation":"Passive findings require human review. This is not a full penetration test or proof that a site is secure."}
