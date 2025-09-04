import os, json, logging, datetime, urllib.request, urllib.parse, xml.etree.ElementTree as ET
import azure.functions as func

app = func.FunctionApp()

BLOB_SAS_URL = os.getenv("BLOB_SAS_URL")
AOAI_ENDPOINT = os.getenv("AOAI_ENDPOINT")
AOAI_KEY = os.getenv("AOAI_KEY")
AOAI_DEPLOY_GPT = os.getenv("AOAI_DEPLOY_GPT","gpt-4o")
AOAI_API_VERSION = os.getenv("AOAI_API_VERSION","2024-02-01")

def _utc_ts(): return datetime.datetime.utcnow().strftime("%Y%m%d_%H%M%S")
def _utc_date(): return datetime.datetime.utcnow().strftime("%Y-%m-%d")

def _http_get(url, timeout=30):
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return r.read()

def _http_put(url, data: bytes, content_type="text/plain; charset=utf-8"):
    req = urllib.request.Request(url=url, data=data, method="PUT")
    req.add_header("x-ms-blob-type", "BlockBlob")
    req.add_header("Content-Type", content_type)
    req.add_header("x-ms-version", "2021-12-02")
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.getcode()

def _container_to_blob_url(container_sas_url: str, blob_name: str) -> str:
    base, qs = container_sas_url.split("?", 1)
    if base.endswith("/"): base = base[:-1]
    return f"{base}/{urllib.parse.quote(blob_name)}?{qs}"

def _save_text(prefix: str, records: list[dict]):
    assert BLOB_SAS_URL, "BLOB_SAS_URL is not set"
    now_utc = datetime.datetime.utcnow().replace(microsecond=0).isoformat()+"Z"
    blob_name = f"{prefix}/{_utc_date()}/vuln_{_utc_ts()}.txt"
    lines = [f"[type=vuln] count={len(records)} ts={now_utc} (UTC)"]
    sep = "-"*60
    for i, r in enumerate(records, 1):
        title=(r.get("title") or "").strip()
        url=(r.get("url") or "").strip()
        pub=(r.get("publishedAt") or "").strip()
        summary=(r.get("summary") or "").strip()
        lines.append(f"\n{i}. {title}")
        lines.append(f"Published: {pub}")
        lines.append(f"URL: {url}")
        lines.append("Summary:")
        lines.append(summary)
        lines.append(sep)
    body = ("\n".join(lines)).encode("utf-8")
    code = _http_put(_container_to_blob_url(BLOB_SAS_URL, blob_name), body)
    if code not in (200,201):
        raise RuntimeError(f"Blob upload failed, HTTP {code}")
    return blob_name

def _ft(el, names):
    for n in names:
        v = el.findtext(n)
        if v: return v.strip()
    return ""

def _fetch_jvn(max_items=10):
    feeds = [
        "https://jvndb.jvn.jp/rss/jvndb_new.xml",                      # JVNDB 新着
        "https://jvn.jp/rss/jvn.rdf",                                   # JVN
        "https://jvndb.jvn.jp/myjvn?method=getVulnOverviewList&feed=rss" # myJVN (RSS)
    ]
    for url in feeds:
        try:
            data = _http_get(url)
            root = ET.fromstring(data)
            items = []
            for it in root.iter():
                tag = it.tag.split("}")[-1]
                if tag not in ("item","entry"): 
                    continue
                title = _ft(it, ["title","{http://purl.org/rss/1.0/}title","{http://www.w3.org/2005/Atom}title"])
                link  = _ft(it, ["link","{http://purl.org/rss/1.0/}link"])
                if not link:
                    lk = it.find("{http://www.w3.org/2005/Atom}link")
                    if lk is not None and "href" in lk.attrib:
                        link = lk.attrib["href"]
                desc  = _ft(it, ["description","{http://purl.org/rss/1.0/}description",
                                 "{http://www.w3.org/2005/Atom}summary","{http://www.w3.org/2005/Atom}content"])
                issued= _ft(it, ["{http://purl.org/dc/terms/}issued","{http://purl.org/dc/elements/1.1/}date","pubDate"])
                if title or link or desc:
                    items.append({"title":title,"link":link,"desc":desc,"publishedAt":issued})
            if items:
                return items[:max_items]
        except Exception as e:
            logging.warning("JVN fetch failed for %s: %s", url, e)
    return []

def _summarize_if_possible(items):
    out=[]
    use_aoai = bool(AOAI_ENDPOINT and AOAI_KEY and AOAI_DEPLOY_GPT)
    for x in items:
        summary=""
        if use_aoai:
            try:
                url = (AOAI_ENDPOINT.rstrip("/") +
                       f"/openai/deployments/{AOAI_DEPLOY_GPT}/chat/completions?api-version={AOAI_API_VERSION}")
                payload = {
                  "messages":[
                    {"role":"system","content":"日本語で3-5文の要約、重要度(Critical/High/Medium/Low)推定、CVE/製品名があれば付記。簡潔に。"},
                    {"role":"user","content": f"タイトル:{x['title']}\n概要:{x['desc']}\nURL:{x['link']}"}
                  ],
                  "temperature":0.2, "max_tokens":500, "model": AOAI_DEPLOY_GPT
                }
                req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), method="POST")
                req.add_header("Content-Type","application/json")
                req.add_header("api-key", AOAI_KEY)
                with urllib.request.urlopen(req, timeout=60) as resp:
                    res=json.loads(resp.read().decode("utf-8"))
                summary = res.get("choices",[{}])[0].get("message",{}).get("content","")
            except Exception as e:
                logging.warning("AOAI summarize failed: %s", e)
        out.append({"source":"JVN iPedia","title":x.get("title",""),"url":x.get("link",""),
                    "publishedAt":x.get("publishedAt",""),"summary":summary})
    return out

@app.function_name(name="vuln_hourly")
@app.schedule(schedule="0 0 * * * *", arg_name="mytimer", use_monitor=True)
def vuln_hourly(mytimer: func.TimerRequest) -> None:
    try:
        rec=_summarize_if_possible(_fetch_jvn(10))
        blob=_save_text("jvn", rec)
        logging.info("saved=%s count=%d", blob, len(rec))
    except Exception as e:
        logging.exception("vuln_hourly failed: %s", e)

@app.function_name(name="vuln_run_now")
@app.route(route="vuln-run-now", methods=["GET","POST"])
def vuln_run_now(req: func.HttpRequest) -> func.HttpResponse:
    try:
        try: body=req.get_json()
        except Exception: body={}
        max_items=int(body.get("max_items",5))
        rec=_summarize_if_possible(_fetch_jvn(max_items))
        blob=_save_text("jvn", rec)
        return func.HttpResponse(json.dumps({"ok":True,"blob":blob,"count":len(rec)}, ensure_ascii=False),
                                 status_code=200, mimetype="application/json")
    except Exception as e:
        logging.exception("vuln_run_now error: %s", e)
        return func.HttpResponse(json.dumps({"ok":False,"error":str(e)}), status_code=500, mimetype="application/json")
        