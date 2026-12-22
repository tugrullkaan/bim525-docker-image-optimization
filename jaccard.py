"""Compare saved Trivy/Grype JSON reports. Python 3.10+, standard library."""
from collections import Counter, defaultdict
from pathlib import Path
from html import escape
import argparse
import json
import re

CVE = re.compile(r"CVE-\d{4}-\d{4,}")
TAGS = ("u1", "u2", "a2", "d2")


def read_pair(folder, tag):
    trivy, grype = [json.loads((folder / f"{tool}-{tag}.json").read_bytes())
                    for tool in ("trivy", "grype")]
    if trivy["Metadata"]["ImageID"] != grype["source"]["target"]["imageID"]:
        raise ValueError(f"{tag}: image mismatch")
    results = [defaultdict(list), defaultdict(list)]
    for result in trivy["Results"]:
        for v in result.get("Vulnerabilities", []):
            key = v["VulnerabilityID"].upper()
            results[0][key].append((key, v["Severity"].title(), v["PkgName"],
                                    v["InstalledVersion"], result["Target"].lstrip("/")))
    for match in grype["matches"]:
        v, pkg = match["vulnerability"], match["artifact"]
        key = v["id"].upper()
        related = {a["id"].upper() for a in match.get("relatedVulnerabilities", [])
                   if CVE.fullmatch(a["id"].upper())}
        canonical = next(iter(related)) if key.startswith("GO-") and len(related) == 1 else key
        paths = ", ".join(loc["path"].lstrip("/") for loc in pkg.get("locations", []))
        results[1][canonical].append((key, v["severity"].title(), pkg["name"], pkg["version"], paths))
    return results


def severity(rows):
    return ", ".join(sorted({row[1] for row in rows}))


def score(a, b):
    if not a | b:
        return "—"
    return f"{len(a & b)}/{len(a | b)} (%{100*len(a & b)/len(a | b):.2f})".replace(".", ",")


def table(headers, rows):
    head = "".join(f"<th>{escape(h)}</th>" for h in headers.split("|"))
    body = []
    for row in rows:
        cells = "".join(f"<td>{escape(str(item))}</td>" for item in row)
        body.append(f"<tr>{cells}</tr>")
    return "<table><thead><tr>"+head+"</tr></thead><tbody>"+"".join(body)+"</tbody></table>"


def detail(rows):
    return " · ".join(sorted({f"{k} / {pkg} {ver} / {path}" for k, _, pkg, ver, path in rows})) or "—"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path, help="Directory containing eight JSON reports")
    parser.add_argument("output", type=Path, help="Output HTML file")
    args = parser.parse_args()
    summary, robustness, sections = [], [], []
    for tag in TAGS:
        pair = read_pair(args.folder, tag)
        a, b = [{k for k in group if CVE.fullmatch(k)} for group in pair]
        raw = [{row[0] for rows in group.values() for row in rows} for group in pair]
        common = a & b
        matrix = Counter((severity(pair[0][k]), severity(pair[1][k])) for k in common)
        equal = sum(n for (x, y), n in matrix.items() if x == y)
        line = [tag.upper(),len(a),len(b),len(a-b),len(b-a),score(a,b),equal,len(common)-equal]
        agreement = f"%{100 * equal / len(common):.2f}".replace(".", ",") if common else "—"
        line.append(agreement)
        print(line, matrix)
        summary.append(line)
        robustness.append([tag.upper(),score(*raw),score(*map(set,pair)),score(a,b)])
        section = f"<h2>{tag.upper()}</h2>"
        section += table("Trivy|Grype|Ortak CVE sayısı", [[x,y,n] for (x,y),n in sorted(matrix.items())])
        for name, keys in [("Farklı önem", {k for k in common if severity(pair[0][k]) != severity(pair[1][k])}),
                           ("Aynı önem", {k for k in common if severity(pair[0][k]) == severity(pair[1][k])}),
                           ("Yalnız Trivy", a-b), ("Yalnız Grype", b-a),
                           ("CVE’ye eşlenemeyen kayıtlar", (set(pair[0])|set(pair[1]))-(a|b))]:
            if not keys:
                continue
            rows = []
            for k in sorted(keys):
                left, right = [group.get(k, []) for group in pair]
                rows.append([k,severity(left) or "—",severity(right) or "—",detail(left),detail(right)])
            section += f"<details open><summary>{name} ({len(rows)})</summary>"
            section += table("Kimlik|Trivy|Grype|Trivy kaydı ve hedefi|Grype kaydı ve konumu",rows)+"</details>"
        sections.append(section)
    page = """<!doctype html><html lang="tr"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>BIM 525 · CVE karşılaştırması</title><style>
body{font:15px/1.5 system-ui;color:#172f46;margin:3%}h2,summary{color:#08645d}p{max-width:100ch}table{border-collapse:collapse;margin:10px 0 24px;width:100%;font-size:14px}
th,td{padding:7px;text-align:left;border-bottom:1px solid #cdd8dd;overflow-wrap:anywhere}th{background:#183b52;color:white}
tr:nth-child(even){background:#eff5f6}summary{font-weight:bold;cursor:pointer}details{margin:12px 0}details table{table-layout:fixed}details th:nth-child(n+4){width:31%}
@media print{body,table{font-size:9pt}th{color:black}tr{break-inside:avoid}h2{break-before:page}@page{size:A4 landscape}}</style>
<h1>Trivy ve Grype bulgularının örtüşmesi</h1>
<p>U1 tek aşamalı Ubuntu, U2 çok aşamalı Ubuntu, A2 Alpine, D2 Distroless Static. Her satırda tek bir imajın iki taraması karşılaştırılır. Jaccard = ortak kimlik sayısı / birleşimdeki kimlik sayısı.</p>
<p>Birincil CVE kayıtları ve Grype’ın relatedVulnerabilities alanında tam bir CVE karşılığı olan GO kayıtları kullanıldı. Paket veya dosya tekrarları bir kez sayıldı. Önem karşılaştırması ortak CVE’lerin araç başına benzersiz önem etiketlerini kullanır. Uyum oranı, önem etiketleri eşleşen ortak CVE sayısının tüm ortak CVE sayısına bölümüdür. İki araç aynı kimliği farklı dosyalarda bulabilir. D2 için yalnız bir ortak CVE vardır.</p>"""
    page += table("İmaj|Trivy CVE|Grype CVE|Yalnız Trivy|Yalnız Grype|Ortak / Birleşim (Jaccard)|Aynı önem|Farklı önem|Uyum oranı",summary)
    page += "<h3>Kimlik tercihinin etkisi</h3><p>İlk sütunda araçların ham birincil kimlikleri, ikincide GO eşleştirmesi sonrasında tüm kimlikler, son sütunda yalnız eşleşmiş veya doğrudan bildirilen CVE’ler yer alır. D2’deki dört Debian DLA duyurusu ayrı listelenmiştir. Her iki araç A2 için dağıtım desteğinin sona erdiğini bildirdi.</p>"
    page += table("İmaj|Birincil kimlikler|GO eşleştirmesi sonrası tüm kimlikler|CVE kümesi",robustness)
    args.output.write_text(page+"".join(sections)+"</html>",encoding="utf8", newline="\n")


if __name__ == "__main__":
    main()
