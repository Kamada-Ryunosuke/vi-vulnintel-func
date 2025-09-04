import os, json, logging, datetime as dt, urllib.request, urllib.parse, xml.etree.ElementTree as ET
import azure.functions as func
import os, json, re, hashlib
from datetime import datetime, timezone, timedelta
from azure.cosmos import CosmosClient, PartitionKey
from azure.cosmos.exceptions import CosmosResourceNotFoundError

app = func.FunctionApp()

BLOB_SAS_URL = os.getenv("BLOB_SAS_URL")
AOAI_ENDPOINT = os.getenv("AOAI_ENDPOINT")
AOAI_KEY = os.getenv("AOAI_KEY")
AOAI_DEPLOY_GPT = os.getenv("AOAI_DEPLOY_GPT","gpt-4o")
AOAI_API_VERSION = os.getenv("AOAI_API_VERSION","2024-02-01")

ENDPOINT  = os.getenv("VI_COSMOS_ENDPOINT")
KEY       = os.getenv("VI_COSMOS_KEY")
DB_NAME   = os.getenv("VI_COSMOS_DB", "VulnerabilityDB")
CONTAINER = os.getenv("VI_COSMOS_CONTAINER", "cve")

ENRICH_NEW_ONLY   = os.getenv("VI_ENRICH_NEW_ONLY","true").lower()=="true"
WM_ENABLE         = os.getenv("VI_WATERMARK_ENABLE","true").lower()=="true"
WM_BACKHOURS      = int(os.getenv("VI_WATERMARK_BACKHOURS","6"))

# ===== Cosmos 初期化 =====
_cosmos_client = CosmosClient(ENDPOINT, credential=KEY)
_db = _cosmos_client.create_database_if_not_exists(DB_NAME)
_container = _db.create_container_if_not_exists(
    id=CONTAINER, partition_key=PartitionKey(path="/cve_id")
)
print(f"[cosmos:init] db={DB_NAME} container={CONTAINER}")

def _utcnow(): return datetime.now(timezone.utc)
def _sha1(s: str) -> str: return hashlib.sha1(s.encode("utf-8")).hexdigest()

# ===== ウォーターマーク =====
def _wm_key(): return "WM:JVN"
def _get_watermark():
    if not WM_ENABLE: return None
    try:
        doc = _container.read_item(item=_wm_key(), partition_key=_wm_key())
        return datetime.fromisoformat(doc.get("last_issued_utc"))
    except CosmosResourceNotFoundError:
        return None
def _set_watermark(dt_iso: str):
    if not WM_ENABLE: return
    _container.upsert_item({"id":_wm_key(),"cve_id":_wm_key(),"last_issued_utc":dt_iso})

# ===== 正規化（JVNアイテム→台帳JSON）=====
def _normalize_jvn(it: dict) -> dict:
    text = f"{it.get('title','')}\n{it.get('description','')}\n{it.get('link','')}"
    m = re.search(r"CVE-\d{4}-\d{4,7}", text)
    cve = m.group(0) if m else None
    issued = it.get("issued")
    src_hash = _sha1(f"{it.get('title','')}|{it.get('description','')}|{it.get('link','')}")
    # CVEが無い時は URL を id にせず、ハッシュ化して禁止文字を回避
    safe_id = cve if cve else f"UNK-{_sha1(it.get('link') or it.get('title') or src_hash)}"
    return {
        "id": safe_id,                              # ★ここがURLではなく安全なID
        "cve_id": cve or "UNKNOWN",                 # パーティションキー
        "source": {"type":"JVN","url":it.get("link")},
        "title": it.get("title"),
        "published": issued[:10] if issued else None,
        "first_seen_utc": _utcnow().isoformat(),
        "last_seen_utc": _utcnow().isoformat(),
        "source_hash": src_hash,
        "summary_done": False,
        "overview_ja": None,
        "impact_scope": [],
        "severity": None,
        "cvss": {"v3":{"base":None,"vector":None,"severity":None}},
        "references": [it.get("link")] if it.get("link") else [],
    }

# ===== 既存レコードの取得（1RU程度）=====
def _get_existing(item_id: str, pk: str):
    try:
        return _container.read_item(item=item_id, partition_key=pk)
    except CosmosResourceNotFoundError:
        return None

def _should_enrich(new_doc, old_doc):
    if not ENRICH_NEW_ONLY: return True
    if old_doc is None: return True
    if old_doc.get("summary_done") and old_doc.get("summary_hash")==new_doc["source_hash"]:
        return False
    return True

# ===== 要約（必要な時だけ）=====
def _enrich_with_aoai(doc: dict) -> dict:
    # まずはダミー（既存のAOAI呼び出しに差し替える前提）
    doc["overview_ja"] = (doc["title"] or "")[:120]
    doc["summary_done"] = True
    doc["summary_model"] = "gpt-4o"
    doc["summary_hash"] = doc["source_hash"]
    return doc

def _process_one(it: dict) -> bool:
    new_doc = _normalize_jvn(it)
    item_id = new_doc["id"]             # ★ドキュメントの id
    pk      = new_doc["cve_id"]         # ★パーティションキー値（"UNKNOWN" 可）

    old = _get_existing(item_id, pk)    # ★ここを修正
    do_enrich = _should_enrich(new_doc, old)

    if old:
        new_doc["first_seen_utc"] = old.get("first_seen_utc", new_doc["first_seen_utc"])
        new_doc["references"] = sorted(list(set((old.get("references") or []) + (new_doc.get("references") or []))))
        if not do_enrich:
            for k in ("overview_ja","impact_scope","severity","cvss","summary_done","summary_model","summary_hash"):
                if k in old: new_doc[k] = old[k]

    if do_enrich:
        new_doc = _enrich_with_aoai(new_doc)

    _container.upsert_item(new_doc)     # upsertは今のままでOK（id/pkは doc に入ってる）
    print(f"[cosmos:upsert] id={item_id} pk={pk} enriched={do_enrich}")
    return True

def _fetch_jvn_with_watermark(max_items=20):
    since = _get_watermark()
    if since: since = since - timedelta(hours=int(WM_BACKHOURS))
    items = _fetch_jvn(max_items=max_items)  # 既存の取得関数を流用
    if since:
        def _parse(s):
            try: return datetime.fromisoformat((s or "").replace("Z","+00:00"))
            except: return None
        items = [x for x in items if _parse(x.get("issued")) and _parse(x["issued"]) >= since]
    return items

def run_pipeline():
    items = _fetch_jvn_with_watermark(max_items=20)
    max_issued = None
    for it in items:
        _process_one(it)
        if it.get("issued") and (not max_issued or it["issued"] > max_issued):
            max_issued = it["issued"]
    if max_issued: _set_watermark(max_issued)


def _utc_ts(): return dt.datetime.utcnow().strftime("%Y%m%d_%H%M%S")
def _utc_date(): return dt.datetime.utcnow().strftime("%Y-%m-%d")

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
        "https://jvndb.jvn.jp/rss/jvndb_new.xml",
        "https://jvn.jp/rss/jvn.rdf",
        "https://jvndb.jvn.jp/myjvn?method=getVulnOverviewList&feed=rss"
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
                description = _ft(it, [
                    "description","{http://purl.org/rss/1.0/}description",
                    "{http://www.w3.org/2005/Atom}summary","{http://www.w3.org/2005/Atom}content"
                ])
                issued = _ft(it, [
                    "{http://purl.org/dc/terms/}issued","{http://purl.org/dc/elements/1.1/}date","pubDate"
                ])
                if title or link or description:
                    items.append({
                        "title": title,
                        "link": link,
                        "description": description,
                        "issued": issued
                    })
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
                    {"role":"user","content": f"タイトル:{x.get('title','')}\n概要:{x.get('description','')}\nURL:{x.get('link','')}"}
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

        # Blob出力の互換フィールド名を維持（publishedAt は issued のコピー）
        out.append({
            "source":"JVN iPedia",
            "title":x.get("title",""),
            "url":x.get("link",""),
            "publishedAt":x.get("issued",""),
            "summary":summary
        })
    return out

@app.function_name(name="vuln_hourly")
@app.schedule(schedule="0 0 * * * *", arg_name="mytimer", use_monitor=True)
def vuln_hourly(mytimer: func.TimerRequest) -> None:
    try:
        run_pipeline()  # ★追加：Cosmos台帳（新規/更新のみ要約）を先に回す
        rec=_summarize_if_possible(_fetch_jvn(10))
        blob=_save_text("jvn", rec)
        logging.info("saved=%s count=%d", blob, len(rec))
    except Exception as e:
        logging.exception("vuln_hourly failed: %s", e)

@app.function_name(name="vuln_run_now")
@app.route(route="vuln-run-now", methods=["GET","POST"])
def vuln_run_now(req: func.HttpRequest) -> func.HttpResponse:
    try:
        run_pipeline()  # ★追加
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
        