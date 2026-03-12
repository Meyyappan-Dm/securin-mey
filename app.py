import json
import math
import sqlite3
import xml.etree.ElementTree as ET
from pathlib import Path

from flask import Flask, jsonify, render_template, request

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "backend" / "cpe.db"
XML_PATH = BASE_DIR / "official-cpe-dictionary_v2 (1).3"
CHUNKS_DIR = BASE_DIR / "nvdcpe-2.0-chunks"

app = Flask(__name__, template_folder=str(BASE_DIR / "templates"))


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS cpes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cpe_title TEXT NOT NULL,
            cpe_22_uri TEXT,
            cpe_23_uri TEXT,
            reference_links TEXT NOT NULL,
            cpe_22_deprecation_date TEXT,
            cpe_23_deprecation_date TEXT
        )
        """
    )
    conn.commit()
    conn.close()


# Generator to iterate over chunked JSON files and yield rows for DB insertion
def iter_chunk_rows():
    for chunk_path in sorted(CHUNKS_DIR.glob("*.json")):
        payload = json.loads(chunk_path.read_text(encoding="utf-8"))
        for product in payload.get("products", []):
            cpe = product.get("cpe", {})
            titles = cpe.get("titles", [])
            english_title = next((item.get("title", "").strip() for item in titles if item.get("lang") == "en"), "")
            refs = [ref.get("ref") for ref in cpe.get("refs", []) if ref.get("ref")]
            cpe23 = cpe.get("cpeName")
            yield (
                english_title or cpe23 or "",
                None,
                cpe23,
                json.dumps(refs),
                None,
                (d := cpe.get("deprecatedBy")) and d[0].get("deprecationDate") and d[0].get("deprecationDate").split("T")[0] or None,
            )

# Generator to iterate over XML items and yield rows for DB insertion
def iter_xml_rows():
    ns = {
        "cpe": "http://cpe.mitre.org/dictionary/2.0",
        "cpe23": "http://scap.nist.gov/schema/cpe-extension/2.3",
    }
    item_tag = f"{{{ns['cpe']}}}cpe-item"

    for _event, item in ET.iterparse(str(XML_PATH), events=("end",)):
        if item.tag != item_tag:
            continue

        title = item.findtext("cpe:title", default="", namespaces=ns)
        cpe22 = item.get("name")
        cpe23_el = item.find("cpe23:cpe23-item", ns)
        refs = [r.get("href") for r in item.findall("cpe:references/cpe:reference", ns) if r.get("href")]

        yield (
            (title or "").strip(),
            cpe22,
            cpe23_el.get("name") if cpe23_el is not None else None,
            json.dumps(refs),
            item.get("deprecation_date").split("T")[0] if item.get("deprecation_date") else None,
            cpe23_el.get("deprecation_date") and cpe23_el.get("deprecation_date").split("T")[0] or None,
        )

        item.clear()

# Seed the database if it's empty, using either the XML or chunked JSON data source
def seed_db():
    conn = get_db()
    count = conn.execute("SELECT COUNT(*) FROM cpes").fetchone()[0]
    if count:
        conn.close()
        return

    if XML_PATH.exists():
        rows = iter_xml_rows()
    elif CHUNKS_DIR.exists():
        rows = iter_chunk_rows()
    else:
        conn.close()
        raise FileNotFoundError("No local CPE data source found in placement folder.")

    insert_sql = """
    INSERT INTO cpes (
        cpe_title, cpe_22_uri, cpe_23_uri, reference_links,
        cpe_22_deprecation_date, cpe_23_deprecation_date
    ) VALUES (?, ?, ?, ?, ?, ?)
    """

    batch = []
    batch_size = 200
    for row in rows:
        batch.append(row)
        if len(batch) >= batch_size:
            conn.executemany(insert_sql, batch)
            conn.commit()
            batch.clear()

    if batch:
        conn.executemany(insert_sql, batch)
        conn.commit()

    conn.close()

# row_to_dict inlined

# Basic home page route
@app.route("/")
def index():
    return render_template("index.html")

# API endpoint for searching CPEs with pagination and filtering
@app.get("/api/cpes")
def get_cpes():
    page = max(int(request.args.get("page", 1)), 1)
    limit = min(max(int(request.args.get("limit", 10)), 1), 100)
    offset = (page - 1) * limit
    conn = get_db()
    total = conn.execute("SELECT COUNT(*) FROM cpes").fetchone()[0]
    rows = conn.execute(
        "SELECT * FROM cpes ORDER BY id LIMIT ? OFFSET ?",
        (limit, offset),
    ).fetchall()
    conn.close()
    return jsonify(
        {
            "page": page,
            "limit": limit,
            "total": total,
            "pages": (total + limit - 1) // limit,
            "data": [{"id":r["id"],"cpe_title":r["cpe_title"],"cpe_22_uri":r["cpe_22_uri"],"cpe_23_uri":r["cpe_23_uri"],"reference_links":json.loads(r["reference_links"] or "[]"),"cpe_22_deprecation_date":r["cpe_22_deprecation_date"],"cpe_23_deprecation_date":r["cpe_23_deprecation_date"]} for r in rows],
        }
    )

# Simple search endpoint supporting partial matches and deprecation filtering
@app.get("/api/cpes/search")
def search_cpes():
    page = max(int(request.args.get("page", 1)), 1)
    limit = min(max(int(request.args.get("limit", 10)), 1), 100)
    offset = (page - 1) * limit

    filters = []
    params = []
    title = request.args.get("cpe_title")
    cpe22 = request.args.get("cpe_22_uri")
    cpe23 = request.args.get("cpe_23_uri")
    dep = request.args.get("deprecation_date")
    if title:
        filters.append("LOWER(cpe_title) LIKE ?")
        params.append(f"%{title.lower()}%")
    if cpe22:
        filters.append("LOWER(cpe_22_uri) LIKE ?")
        params.append(f"%{cpe22.lower()}%")
    if cpe23:
        filters.append("LOWER(cpe_23_uri) LIKE ?")
        params.append(f"%{cpe23.lower()}%")
    if dep:
        filters.append(
            "((cpe_22_deprecation_date IS NOT NULL AND cpe_22_deprecation_date < ?) "
            "OR (cpe_23_deprecation_date IS NOT NULL AND cpe_23_deprecation_date < ?))"
        )
        params.extend([dep, dep])
    where_sql = (" WHERE " + " AND ".join(filters)) if filters else ""
    conn = get_db()

    total = conn.execute(f"SELECT COUNT(*) FROM cpes{where_sql}", params).fetchone()[0]
    rows = conn.execute(
        f"SELECT * FROM cpes{where_sql} ORDER BY id LIMIT ? OFFSET ?",
        (*params, limit, offset),
    ).fetchall()
    conn.close()
    return jsonify(
        {
            "page": page,
            "limit": limit,
            "total": total,
            "pages": (total + limit - 1) // limit,
        "data": [{"id":r["id"],"cpe_title":r["cpe_title"],"cpe_22_uri":r["cpe_22_uri"],"cpe_23_uri":r["cpe_23_uri"],"reference_links":json.loads(r["reference_links"] or "[]"),"cpe_22_deprecation_date":r["cpe_22_deprecation_date"],"cpe_23_deprecation_date":r["cpe_23_deprecation_date"]} for r in rows],
        }
    )


if __name__ == "__main__":
    import threading

    init_db()
    def _seed_db_safe():
        try:
            seed_db()
        except Exception as e:
            print(f"[seed_db] failed: {e}")

    threading.Thread(target=_seed_db_safe, daemon=True).start()
    app.run(debug=True, use_reloader=False)
