#!/usr/bin/env python3
import argparse
import json
import re
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.append(str(SCRIPT_DIR))

import VCDB_parser
import STIX_parser


def sanitize_name(name: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_-]", "_", name)


def resolve_input(target: str) -> tuple[str, Path, str | None]:
    """
    입력 인자를 자동 판별해 (포맷, 파일경로, 캠페인ID) 반환
    """
    p = Path(target)
    if p.exists() and p.is_file():
        with open(p, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and data.get("type") == "bundle" and "objects" in data:
            return "STIX", p.resolve(), None
        if isinstance(data, dict) and any(k in data for k in ("incident_id", "action", "asset", "actor")):
            return "VCDB", p.resolve(), None
        raise ValueError(f"알 수 없는 JSON 스키마입니다: {p}")

    clean_target = target.removesuffix(".json").removesuffix(".P").lower()

    # data.VCDB 및 data.json(폴더) 등 모든 하위 디렉토리에서 일치하는 VCDB JSON 파일 검색
    for search_dir in (SCRIPT_DIR / "data.VCDB", SCRIPT_DIR / "data.json"):
        if search_dir.exists() and search_dir.is_dir():
            matches = [
                f for f in search_dir.rglob("*")
                if f.is_file() and f.stem.lower() == clean_target and f.suffix.lower() == ".json"
            ]
            if matches:
                return "VCDB", matches[0].resolve(), None

    # STIX 캠페인 ID 단축 입력 지원 (예: C0001)
    stix_path, campaign_id = STIX_parser.resolve_stix_input(target, SCRIPT_DIR)
    return "STIX", stix_path, campaign_id


def run_unified(target: str, campaign_override: str | None, outdir: Path, show_graph: bool):
    fmt, file_path, auto_cid = resolve_input(target)
    cid = campaign_override or auto_cid
    print(f"[1/4] 입력 포맷 자동 감지: {fmt} ({file_path.name})")

    if fmt == "VCDB":
        with open(file_path, "r", encoding="utf-8") as f:
            vcdb_data = json.load(f)
        schema = VCDB_parser.extract_common_schema(vcdb_data)
        if not schema:
            print("[!] 파싱 제외 대상 사건(비침투/데이터 부족)입니다.")
            sys.exit(1)
        item_id = sanitize_name(schema.get("incident_id", file_path.stem))
        work_dir = outdir / f"VCDB_{item_id}"

    else:  # STIX 2.1
        schemas = STIX_parser.parse_stix_bundle(str(file_path))
        if not schemas:
            raise ValueError(f"번들에서 추출된 캠페인 스키마가 없습니다: {file_path}")

        if cid:
            matched = [
                s for s in schemas
                if cid.lower() in str(s.get("incident_id", "")).lower()
                or cid.lower() in str(s.get("campaign_id", "")).lower()
                or cid.lower() in str(s.get("title", "")).lower()
            ]
            if not matched:
                raise ValueError(f"'{file_path.name}' 내부에서 캠페인 '{cid}'를 찾을 수 없습니다.")
            schema = matched[0]
        else:
            schema = schemas[0]

        raw_id = schema.get("campaign_id") or schema.get("incident_id") or cid or "campaign"
        item_id = sanitize_name(str(raw_id))
        work_dir = outdir / f"STIX_{item_id}"

    work_dir.mkdir(parents=True, exist_ok=True)
    p_file = work_dir / f"{item_id}.P"

    print(f"[2/4] 공통 8대 스키마 추출 완료 -> ID: {item_id}")
    datalog_code = VCDB_parser.generate_datalog(schema)
    with open(p_file, "w", encoding="utf-8") as f:
        f.write(datalog_code)
    print(f"[3/4] MulVAL Datalog(.P) 생성 완료: {p_file}")

    print(f"[4/4] MulVAL 공격 그래프 생성 실행 (경로: {work_dir})")
    VCDB_parser.build_and_show_graph(str(p_file), work_dir)


def main():
    parser = argparse.ArgumentParser(
        description="이기종 보안 위협 데이터(VCDB / MITRE STIX 2.1) 통합 MulVAL 공격 그래프 파이프라인"
    )
    parser.add_argument("target", help="VCDB JSON 경로/ID, STIX 2.1 JSON 경로, 또는 STIX 캠페인 ID (예: C0001)")
    parser.add_argument("-c", "--campaign", default=None, help="STIX 번들 파일 지정 시 특정 캠페인 ID 선택 (예: C0001)")
    parser.add_argument("-o", "--outdir", default="./output_unified", help="출력 디렉토리 (기본값: ./output_unified)")
    parser.add_argument("--no-gui", action="store_true", help="그래프 뷰어 팝업 생략 옵션")
    args = parser.parse_args()

    run_unified(args.target, args.campaign, Path(args.outdir), show_graph=not args.no_gui)


if __name__ == "__main__":
    main()
