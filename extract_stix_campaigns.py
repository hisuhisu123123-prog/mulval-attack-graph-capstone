import json
import re
from pathlib import Path


def sanitize_filename(name: str) -> str:
    cleaned = re.sub(r'[\\/:*?"<>|]+', "_", name).strip()
    return re.sub(r"\s+", "_", cleaned) or "unnamed"


def extract_campaigns(
    data_dir: Path,
    out_dir: Path,
    include_revoked_or_deprecated: bool = True,
) -> None:
    sources = [
        ("enterprise", data_dir / "enterprise-attack.json"),
        ("ics", data_dir / "ics-attack.json"),
    ]

    out_dir.mkdir(parents=True, exist_ok=True)
    manifest = []

    for domain, json_path in sources:
        if not json_path.exists():
            print(f"[WARN] 파일 없음: {json_path}")
            continue

        domain_dir = out_dir / domain
        domain_dir.mkdir(parents=True, exist_ok=True)

        with json_path.open(encoding="utf-8") as f:
            bundle = json.load(f)

        objects = bundle.get("objects", [])

        # 참고용: 캠페인과 연결된 relationship 수 집계
        rel_counts: dict[str, int] = {}
        for obj in objects:
            if obj.get("type") == "relationship":
                src = obj.get("source_ref", "")
                dst = obj.get("target_ref", "")
                for ref in (src, dst):
                    if ref.startswith("campaign--"):
                        rel_counts[ref] = rel_counts.get(ref, 0) + 1

        campaigns = [obj for obj in objects if obj.get("type") == "campaign"]
        saved_count = 0

        for idx, camp in enumerate(campaigns, start=1):
            revoked = bool(camp.get("revoked", False))
            deprecated = bool(camp.get("x_mitre_deprecated", False))

            if not include_revoked_or_deprecated and (revoked or deprecated):
                continue

            ext_id = ""
            for ref in camp.get("external_references", []):
                if ref.get("external_id"):
                    ext_id = ref["external_id"]
                    break

            camp_name = camp.get("name", f"campaign_{idx}")
            file_prefix = f"{ext_id}_" if ext_id else f"{idx:03d}_"
            out_file = domain_dir / f"{file_prefix}{sanitize_filename(camp_name)}.json"

            # 단일 캠페인 STIX 번들 형태로 저장 (파서에서 그대로 읽기 편하도록 구성)
            single_bundle = {
                "type": "bundle",
                "id": f"bundle--{camp.get('id', f'{domain}-{idx}')}",
                "objects": [camp],
            }

            with out_file.open("w", encoding="utf-8") as wf:
                json.dump(single_bundle, wf, ensure_ascii=False, indent=2)

            saved_count += 1
            manifest.append(
                {
                    "domain": domain,
                    "stix_id": camp.get("id"),
                    "external_id": ext_id,
                    "name": camp_name,
                    "revoked": revoked,
                    "deprecated": deprecated,
                    "related_relationships": rel_counts.get(camp.get("id", ""), 0),
                    "file": str(out_file.relative_to(out_dir)),
                }
            )

        print(f"[{domain}] 전체 campaign {len(campaigns)}개 중 {saved_count}개 저장 -> {domain_dir}")

    manifest_path = out_dir / "manifest.json"
    with manifest_path.open("w", encoding="utf-8") as mf:
        json.dump(manifest, mf, ensure_ascii=False, indent=2)

    print(f"총 {len(manifest)}개 캠페인 저장 완료 (목록: {manifest_path})")


if __name__ == "__main__":
    base_parser_dir = Path.home() / "mulval" / "parser"
    mitre_data_dir = base_parser_dir / "data.mitre"
    output_data_dir = base_parser_dir / "campaigns.data"

    extract_campaigns(
        data_dir=mitre_data_dir,
        out_dir=output_data_dir,
        include_revoked_or_deprecated=True,
    )
