import json
import logging
import os
import threading
from datetime import date, datetime, timedelta, timezone

from flask import Flask, abort, jsonify, request, send_from_directory

import db
import magic
import updater
import versions
from tags import PRODUCT_VENDOR, TAGS, search_terms, tag_for

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

app = Flask(__name__, static_folder="static", static_url_path="/static")


@app.after_request
def _no_store(resp):
    """Les réponses d'API ne doivent jamais être mises en cache par le navigateur :
    sinon une correction côté serveur reste invisible tant que l'URL est identique."""
    if request.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store, max-age=0"
    return resp

SORTS = {
    "published": "published DESC",
    "score": "score IS NULL, score DESC, published DESC",
    "stars": "max_stars DESC, poc_count DESC, published DESC",
}
SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"}


def _split(arg):
    return [v for v in (request.args.get(arg) or "").split(",") if v]


def _vendor_match(needle):
    """Clause « cet éditeur est exactement <needle> ». Les entrées de search_prod sont
    encadrées par « | » et de la forme « éditeur produit » : on exige donc un espace ou un
    « | » juste après, sinon « wordpress » matcherait l'éditeur « wordpresschef »."""
    return "(search_prod LIKE ? OR search_prod LIKE ?)", [f"%|{needle} %", f"%|{needle}|%"]


def _vendor_needles(tag):
    """Éditeurs dont la présence signifie « cette techno est le produit vulnérable ».
    PRODUCT_VENDOR quand l'éditeur ne porte pas le nom de la techno (nginx -> f5),
    sinon le nom du tag et ses termes de recherche."""
    vendors = PRODUCT_VENDOR.get(tag)
    if vendors:
        return sorted({v.strip().lower() for v in vendors.split("|") if v.strip()})
    return sorted({tag.lower(), *(t.lower() for t in search_terms(tag))})


HEAD_CHARS = 160          # « nommée en tête » = dans les premiers caractères de la description


def _head_match(needles):
    """Clause « la techno est nommée en tête de la description », donc la vulnérabilité
    porte sur elle, plutôt que de la mentionner en passant."""
    cond = " OR ".join([f"lower(substr(description, 1, {HEAD_CHARS})) LIKE ?"] * len(needles))
    return f"({cond})", [f"%{n}%" for n in needles]


def _strict_needles(term):
    """(éditeurs, noms) à chercher pour le mode strict."""
    tag = tag_for(term)
    typed = " ".join(term.lower().split())
    if tag:
        return _vendor_needles(tag), sorted({typed, tag.lower()})
    return [typed], [typed]


def strict_tier(conn, term, allow_head=True):
    """Niveau de resserrement applicable à cette techno :
      1 — son ÉDITEUR la porte (WordPress, nginx, Windows…) : on isole le produit lui-même ;
      2 — aucun éditeur ne la porte (SMB, LDAP, Active Directory : ce sont des protocoles),
          mais elle est nommée en tête de certaines descriptions ;
      0 — ni l'un ni l'autre : le strict n'apporterait rien, on garde le résultat normal
          plutôt que d'afficher une liste vide."""
    vendors, names = _strict_needles(term)
    base, base_ps = (f"id IN (SELECT cve_id FROM cve_tags WHERE tag = ?)", [tag_for(term)]) \
        if tag_for(term) else ("1", [])
    subs = [_vendor_match(v) for v in vendors]
    clause = " OR ".join(c for c, _ in subs)
    ps = [p for _, pl in subs for p in pl]
    if conn.execute(f"SELECT COUNT(*) FROM cves WHERE {base} AND ({clause})", base_ps + ps).fetchone()[0]:
        return 1
    if allow_head:
        clause, ps = _head_match(names)
        if conn.execute(f"SELECT COUNT(*) FROM cves WHERE {base} AND {clause}", base_ps + ps).fetchone()[0]:
            return 2
    return 0


def _term_clause(term, strict=0):
    """Clause SQL d'une techno.

    Par défaut on filtre sur le tag, qui couvre tout l'écosystème : une CVE de plugin
    WordPress est taguée WordPress bien que le produit vulnérable soit le plugin.
    En mode strict, la techno doit être le **produit vulnérable** lui-même (WordPress core)."""
    vendors, names = _strict_needles(term)
    tag = tag_for(term)
    clause, params = ("id IN (SELECT cve_id FROM cve_tags WHERE tag = ?)", [tag]) if tag \
        else ("search LIKE ?", [f"%{' '.join(term.lower().split())}%"])
    if strict == 1:
        subs = [_vendor_match(v) for v in vendors]
        clause += " AND (" + " OR ".join(c for c, _ in subs) + ")"
        params += [p for _, ps in subs for p in ps]
    elif strict == 2:
        sub, ps = _head_match(names)
        clause += f" AND {sub}"
        params += ps
    return f"({clause})", params


def _filters(conn, loose=False):
    """Construit la clause WHERE à partir des paramètres de requête.

    `loose` concerne la recherche en texte libre : par défaut on n'interroge que le produit
    vulnérable (search_prod), car une description cite souvent des technos tierces — chercher
    « sqlite » ne doit pas remonter une CVE de l'application JAL qui manipule un fichier
    .sqlite. Le mode large (description incluse) sert de repli quand le mode strict ne
    renvoie rien, pour que les termes conceptuels (« ssrf », « deserialization ») marchent."""
    where, params = [], []
    # Magic filter : CVE correspondant à au moins une de ses technos
    strict = request.args.get("strict") == "1"
    magic_terms = magic.get_terms(conn, request.args.get("magic") or "") if request.args.get("magic") else None
    if magic_terms is not None:
        clauses = [_term_clause(t, strict_tier(conn, t) if strict else 0) for t in magic_terms]
        where.append("(" + " OR ".join(c for c, _ in clauses) + ")" if clauses else "0")
        params += [p for _, ps in clauses for p in ps]
    q_raw = request.args.get("q") or ""
    q_tag = tag_for(q_raw)
    if q_tag:
        # Nom de techno tapé (« windows ») : on filtre sur le tag, qui couvre aussi les composants
        # dont la description ne cite pas la techno (ex. Microsoft Defender).
        # En strict, on exige en plus que la techno soit le produit vulnérable.
        clause, ps = _term_clause(request.args.get("q"), strict_tier(conn, q_raw) if strict else 0)
        where.append(clause)
        params += ps
    else:
        if strict and q_raw.strip() and strict_tier(conn, q_raw, allow_head=False) == 1:
            clause, ps = _vendor_match(" ".join(q_raw.lower().split()))
            where.append(clause)
            params += ps
        else:
            column = "search" if loose else "search_prod"
            for token in (request.args.get("q") or "").lower().split():
                where.append(f"{column} LIKE ?")
                params.append(f"%{token}%")
    if request.args.get("poc") == "1":
        where.append("has_poc = 1")
    liked = request.args.get("liked") == "1"
    if liked:
        where.append("id IN (SELECT cve_id FROM likes)")
    days = request.args.get("days", type=int)
    q = (request.args.get("q") or "").strip()
    # La période est ignorée pour les favoris et pour une recherche par identifiant
    if days and not liked and not updater.CVE_RE.fullmatch(q):
        where.append("published >= ?")
        params.append((datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=days)).isoformat())
    severities = [s for s in _split("severity") if s in SEVERITIES]
    if severities:
        clause = "severity IN (%s)" % ",".join("?" * len(severities))
        if "NONE" in severities:
            clause = f"({clause} OR severity IS NULL)"
        where.append(clause)
        params += severities
    return (" WHERE " + " AND ".join(where)) if where else "", params


@app.get("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


@app.get("/api/cves")
def list_cves():
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(200, max(10, request.args.get("per_page", 50, type=int)))
    order = SORTS.get(request.args.get("sort"), SORTS["published"])

    q = (request.args.get("q") or "").strip()
    free_text = bool(q) and not tag_for(q)
    with db.connect() as conn:
        # Le repli ne dépend que du terme : si aucun PRODUIT ne le porte (« ssrf »), on élargit
        # à la description. Il ne doit pas se déclencher parce que la sévérité ou le filtre PoC
        # ont vidé le résultat — sinon ces filtres feraient réapparaître le bruit.
        loose = False
        if free_text and request.args.get("strict") != "1":
            tokens = [f"%{t}%" for t in q.lower().split()]
            clause = " AND ".join(["search_prod LIKE ?"] * len(tokens))
            loose = conn.execute(f"SELECT COUNT(*) FROM cves WHERE {clause}", tokens).fetchone()[0] == 0
        where, params = _filters(conn, loose=loose)
        # Un favori ajouté depuis une carte trending peut ne pas être encore en base : il
        # resterait invisible, et impossible à retirer. On relance sa récupération ici, à
        # chaque consultation des favoris, pour que la liste se répare d'elle-même.
        pending = []
        if request.args.get("liked") == "1":
            pending = [r[0] for r in conn.execute(
                "SELECT cve_id FROM likes WHERE cve_id NOT IN (SELECT id FROM cves)")]
        total = conn.execute(f"SELECT COUNT(*) FROM cves{where}", params).fetchone()[0]
        rows = conn.execute(
            f"""SELECT id, published, description, score, severity, tags, has_poc, poc_count, max_stars,
                       id IN (SELECT cve_id FROM likes) AS liked
                FROM cves{where} ORDER BY {order} LIMIT ? OFFSET ?""",
            params + [per_page, (page - 1) * per_page]).fetchall()

    items = [{
        "id": r["id"], "published": r["published"], "score": r["score"], "severity": r["severity"],
        "summary": (r["description"] or "")[:220], "tags": json.loads(r["tags"]),
        "has_poc": bool(r["has_poc"]), "poc_count": r["poc_count"],
        "max_stars": r["max_stars"] if r["max_stars"] >= 0 else None, "liked": bool(r["liked"]),
    } for r in rows]
    if pending:
        updater.prefetch_cves(pending)
        # Affichés quand même, en squelette : une CVE retirée du catalogue ne sera jamais
        # retrouvée, et sans carte elle resterait un favori invisible, impossible à enlever.
        if page == 1:
            items += [{"id": cid, "published": None, "score": None, "severity": None,
                       "summary": "", "tags": [], "has_poc": False, "poc_count": 0,
                       "max_stars": None, "liked": True, "unknown": True} for cid in pending]
        total += len(pending)
    return jsonify(total=total, page=page, per_page=per_page, items=items, pending=len(pending))


@app.get("/api/cves/<cve_id>")
def get_cve(cve_id):
    cve_id = cve_id.upper()
    if not updater.CVE_RE.fullmatch(cve_id):
        abort(404)
    with db.connect() as conn:
        r = conn.execute("SELECT * FROM cves WHERE id = ?", (cve_id,)).fetchone()
        if not r:
            # CVE absente (ex. ouverte depuis la page trending) : on la récupère auprès de la NVD
            try:
                updater.search_nvd(conn, cve_id)
            except Exception as e:  # noqa: BLE001
                logging.warning("Fetching %s failed: %s", cve_id, e)
            r = conn.execute("SELECT * FROM cves WHERE id = ?", (cve_id,)).fetchone()
        liked = conn.execute("SELECT 1 FROM likes WHERE cve_id = ?", (cve_id,)).fetchone() is not None
        aliases = [a[0] for a in conn.execute("SELECT alias FROM cve_aliases WHERE cve_id = ?", (cve_id,))]
        ranges = conn.execute("SELECT product, exact, start, start_incl, end, end_incl FROM cve_versions WHERE cve_id = ?",
                              (cve_id,)).fetchall()
    if not r:
        abort(404)
    pocs = json.loads(r["pocs"])
    poc_urls = {p["url"] for p in pocs}
    articles = [ref for ref in json.loads(r["refs"]) if ref["url"] not in poc_urls]
    return jsonify(
        id=r["id"], published=r["published"], last_modified=r["last_modified"], status=r["status"],
        description=r["description"], score=r["score"], severity=r["severity"],
        cvss_version=r["cvss_version"], vector=r["vector"], cwes=json.loads(r["cwes"]),
        products=json.loads(r["products"]), tags=json.loads(r["tags"]),
        pocs=pocs, articles=articles, liked=liked, aliases=aliases,
        versions=[{"product": r["product"], "range": versions.describe(tuple(r)[1:])} for r in ranges
                  if r["exact"] or r["start"] or r["end"]],
    )


@app.post("/api/likes/<cve_id>")
def set_like(cve_id):
    cve_id = cve_id.upper()
    if not updater.CVE_RE.fullmatch(cve_id):
        abort(400)
    liked = bool((request.get_json(silent=True) or {}).get("liked"))
    with db.connect() as conn:
        if liked:
            conn.execute("INSERT OR IGNORE INTO likes(cve_id, liked_at) VALUES (?, ?)",
                         (cve_id, datetime.now().isoformat(timespec="seconds")))
        else:
            conn.execute("DELETE FROM likes WHERE cve_id = ?", (cve_id,))
        missing = liked and not conn.execute("SELECT 1 FROM cves WHERE id = ?", (cve_id,)).fetchone()
    if missing:
        updater.prefetch_cves([cve_id])  # pour qu'elle apparaisse dans les favoris
    return jsonify(cve_id=cve_id, liked=liked)


@app.get("/api/trending")
def trending():
    # La période suit le menu « Recherche sur… » : Trending et la liste parlent de la même fenêtre
    days = request.args.get("days", updater.TRENDING_DAYS, type=int)
    with db.connect() as conn:
        items = updater.get_trending(conn, days)
        ids = list({i["cve_id"] for i in items})
        marks = ",".join("?" * len(ids))
        known = {r["id"]: r for r in conn.execute(
            f"SELECT id, score, severity, description, tags, has_poc, pocs FROM cves WHERE id IN ({marks})", ids)} if ids else {}
        likes = {r[0] for r in conn.execute(f"SELECT cve_id FROM likes WHERE cve_id IN ({marks})", ids)} if ids else set()
    missing = [i for i in ids if i not in known]
    if missing:
        updater.prefetch_cves(missing)  # complétées en arrière-plan, l'interface rafraîchit ensuite
    out = []
    for i in items:
        r = known.get(i["cve_id"])
        # La recherche GitHub ne voit que les dépôts créés dans la fenêtre. On complète avec
        # tous les PoC connus de la CVE (index PoC-in-GitHub), sinon la carte annonce moins
        # d'étoiles que le panneau de détail pour la même vulnérabilité.
        pocs = [{"name": i["name"], "url": i["url"], "stars": i["stars"], "created": i["created"]},
                *i["others"]]
        seen = {p["url"].rstrip("/").lower() for p in pocs}
        for p in (json.loads(r["pocs"]) if r else []):
            if p.get("stars") is None:
                continue                      # Exploit-DB / référence NVD : pas d'étoiles
            url = (p.get("url") or "").rstrip("/").lower()
            if not url or url in seen:
                continue
            seen.add(url)
            pocs.append({"name": p["name"], "url": p["url"], "stars": p["stars"],
                         "created": p.get("updated")})
        pocs.sort(key=lambda p: -(p["stars"] or 0))
        best, others = pocs[0], pocs[1:]
        out.append({**i, **best, "others": others,
                    "poc_count": len(pocs), "total_stars": sum(p["stars"] or 0 for p in pocs),
                    "liked": i["cve_id"] in likes, "known": r is not None,
                    "score": r["score"] if r else None, "severity": r["severity"] if r else None,
                    "summary": (r["description"] or "")[:220] if r else None,
                    "tags": json.loads(r["tags"]) if r else []})
    # Le classement suit les étoiles réellement affichées
    out.sort(key=lambda x: -(x["stars"] or 0))
    return jsonify(items=out, pending=len(missing), days=max(1, min(days, 1095)))


def _run_searches(conn, items, days, progress_key=None):
    """Lance les recherches NVD de plusieurs technos (une techno peut valoir plusieurs termes)."""
    total = {"fetched": 0, "added": 0, "cached": True, "partial": False}
    for i, (label, terms, aliases, exact) in enumerate(items, 1):
        if progress_key:
            updater.search_progress[progress_key] = f"{i}/{len(items)} · {label}"
        for t in terms:
            r = updater.search_nvd(conn, t, days, aliases=aliases, exact=exact)
            total["fetched"] += r["fetched"]
            total["added"] += r["added"]
            total["cached"] = total["cached"] and r["cached"]
            total["partial"] = total["partial"] or r.get("partial", False)
    if progress_key:
        updater.search_progress.pop(progress_key, None)
    return total


@app.post("/api/search-nvd")
def search_nvd():
    """Complète la base avec les CVE de la NVD correspondant à un terme ou à un tag."""
    body = request.get_json(silent=True) or {}
    term = (body.get("term") or "").strip()
    # Une techno (tag cliqué, ou nom de tag tapé) est cherchée sous tous ses termes NVD ;
    # un terme libre peut aussi être un surnom (RedSun…) résolu via GitHub.
    tag = body.get("tag") if body.get("tag") in TAGS else tag_for(term)
    terms = search_terms(tag) if tag else [term]
    if not tag and not 3 <= len(term) <= 100:
        return jsonify(error="Term too short or too long"), 400
    days = body.get("days") or updater.SEARCH_DEFAULT_DAYS
    try:
        with db.connect() as conn:
            total = _run_searches(conn, [(term or tag, terms, not tag, False)], days)
    except Exception as e:  # noqa: BLE001 — erreur réseau / quota NVD remontée à l'interface
        logging.warning("NVD search \"%s\" failed: %s", term or tag, e)
        return jsonify(error="NVD unavailable, try again in a moment"), 502
    return jsonify(term=", ".join(terms), **total)


# --------------------------------------------------------------------------- Magic filters

def _magic_name(name):
    name = " ".join((name or "").split())
    if not 1 <= len(name) <= 60:
        abort(400, "Invalid name")
    return name


@app.get("/api/magic")
def magic_list():
    with db.connect() as conn:
        return jsonify(magic.all_filters(conn))


@app.post("/api/magic")
def magic_create():
    name = _magic_name((request.get_json(silent=True) or {}).get("name"))
    with db.connect() as conn:
        if magic.get_terms(conn, name) is not None:
            return jsonify(error="A magic filter already has that name"), 409
        magic.create(conn, name)
        return jsonify(magic.all_filters(conn))


@app.delete("/api/magic/<path:name>")
def magic_delete(name):
    with db.connect() as conn:
        magic.delete(conn, name)
        return jsonify(magic.all_filters(conn))


@app.post("/api/magic/<path:name>/terms")
def magic_terms(name):
    """Ajoute ({"add": "nginx"}) ou retire ({"remove": "nginx"}) une techno d'un magic filter."""
    body = request.get_json(silent=True) or {}
    with db.connect() as conn:
        terms = magic.get_terms(conn, name)
        if terms is None:
            abort(404)
        add = " ".join((body.get("add") or "").split())
        if add and len(add) <= 100 and add.lower() not in (t.lower() for t in terms):
            terms.append(add)
        if body.get("remove"):
            terms = [t for t in terms if t.lower() != body["remove"].lower()]
        magic.set_terms(conn, name, terms)
        return jsonify(magic.all_filters(conn))


@app.post("/api/magic/<path:name>/search")
def magic_search(name):
    """Recherche NVD de toutes les technos d'un magic filter (expression exacte)."""
    days = (request.get_json(silent=True) or {}).get("days") or updater.SEARCH_DEFAULT_DAYS
    with db.connect() as conn:
        terms = magic.get_terms(conn, name)
    if terms is None:
        abort(404)
    try:
        with db.connect() as conn:
            items = []
            for t in terms:
                tag = tag_for(t)
                items.append((t, search_terms(tag) if tag else [t], False, True))
            total = _run_searches(conn, items, days, progress_key="magic")
    except Exception as e:  # noqa: BLE001
        logging.warning("Magic filter \"%s\" failed: %s", name, e)
        updater.search_progress.pop("magic", None)
        return jsonify(error="NVD unavailable, try again in a moment"), 502
    return jsonify(term=name, **total)


# --------------------------------------------------------------------------- Réglages

def _nvd_key_state(conn):
    """État de la clé NVD. La clé complète n'est jamais renvoyée au navigateur."""
    stored = db.get_meta(conn, "nvd_api_key")
    key = updater.get_api_key()
    return {
        "set": bool(key),
        "source": "interface" if stored else ("environnement" if key else None),
        "hint": f"…{key[-4:]}" if key else None,
    }


@app.get("/api/settings")
def get_settings():
    with db.connect() as conn:
        return jsonify(nvd_key=_nvd_key_state(conn))


@app.post("/api/settings/nvd-key")
def set_nvd_key():
    key = ((request.get_json(silent=True) or {}).get("key") or "").strip()
    if not 8 <= len(key) <= 100:
        return jsonify(error="Invalid key (unexpected length)"), 400
    valid = updater.validate_api_key(key)
    if valid is None:
        return jsonify(error="NVD unreachable: key could not be checked, try again"), 502
    if not valid:
        return jsonify(error="Key rejected by the NVD"), 400
    with db.connect() as conn:
        db.set_meta(conn, "nvd_api_key", key)
        conn.commit()
        updater.set_api_key(key)
        logging.info("NVD key saved (…%s): searches sped up", key[-4:])
        return jsonify(ok=True, nvd_key=_nvd_key_state(conn))


@app.delete("/api/settings/nvd-key")
def delete_nvd_key():
    with db.connect() as conn:
        conn.execute("DELETE FROM meta WHERE key = 'nvd_api_key'")
        conn.commit()
        updater.load_api_key(conn)   # repli éventuel sur la variable d'environnement
        return jsonify(ok=True, nvd_key=_nvd_key_state(conn))


@app.get("/api/status")
def get_status():
    with db.connect() as conn:
        last = db.get_meta(conn, "last_update")
        total = conn.execute("SELECT COUNT(*) FROM cves").fetchone()[0]
    return jsonify(**updater.status.as_dict(), last_update=last, total=total,
                   searches=dict(updater.search_progress),
                   window_days=updater.WINDOW_DAYS)


@app.post("/api/update")
def trigger_update():
    if updater.status.as_dict()["running"]:
        return jsonify(started=False, reason="Update already running"), 409
    updater.start_update_thread()
    return jsonify(started=True)


def startup():
    db.init()
    with db.connect() as conn:
        # Recalcule les tags uniquement si tags.py a changé depuis le dernier lancement
        updater.load_api_key(conn)
        updater.retag_if_needed(conn)
        magic.seed(conn)
        # Texte de recherche v2 (sans les descriptions de PoC) : recalcul unique de toutes les CVE ;
        # sinon on garde les surnoms (RedSun…) à jour dans le texte de leurs CVE
        if db.get_meta(conn, "search_text_version") != "2":
            logging.info("Rebuilding the search text…")
            updater.rebuild_pocs(conn, [r[0] for r in conn.execute("SELECT id FROM cves")])
            db.set_meta(conn, "search_text_version", "2")
            conn.commit()
        else:
            updater.rebuild_pocs(conn, [r[0] for r in conn.execute("SELECT DISTINCT cve_id FROM cve_aliases")])
        # Index de recherche par produit : calcul unique pour les CVE déjà en base
        if db.get_meta(conn, "search_prod_version") != "2":
            logging.info("Building the per-product search index…")
            updater.rebuild_pocs(conn, [r[0] for r in conn.execute("SELECT id FROM cves")])
            db.set_meta(conn, "search_prod_version", "2")
            conn.commit()
        # Date du PoC le plus récent : calcul unique pour les CVE déjà en base
        if db.get_meta(conn, "poc_date_version") != "1":
            logging.info("Computing PoC dates…")
            updater.rebuild_pocs(conn, [r[0] for r in conn.execute(
                """SELECT id FROM cves WHERE has_poc = 1 OR id IN (SELECT cve_id FROM poc_cache)
                   OR id IN (SELECT cve_id FROM exploitdb) OR id IN (SELECT cve_id FROM github_pocs)""")])
            db.set_meta(conn, "poc_date_version", "1")
            conn.commit()
        last = db.get_meta(conn, "last_update")
        backfilled = db.get_meta(conn, "versions_backfilled") == "1"
    if not backfilled:
        logging.info("Backfilling version ranges in the background")
        threading.Thread(target=updater.backfill_versions, daemon=True).start()
    elif not last or date.fromisoformat(last[:10]) < date.today():
        logging.info("Data missing or older than today: updating in the background")
        updater.start_update_thread()


if __name__ == "__main__":
    startup()
    host = os.environ.get("VEILLE_HOST", "127.0.0.1")
    port = int(os.environ.get("VEILLE_PORT", "6060"))
    app.run(host=host, port=port, debug=False, threaded=True)
