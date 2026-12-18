import json
import os
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional

# 기존 VCDB_parser.py의 정규화, 프로토콜/포트 추론, Datalog 생성, 그래프 시각화 함수 재사용
from VCDB_parser import (
    build_and_show_graph,
    generate_datalog,
    infer_proto_port,
    sanitize_atom,
)

# MITRE ATT&CK 대표 기법(TID 및 기법명 키워드)별 기본 (프로토콜, 포트) 보조 매핑
MITRE_TECH_PROTO_PORT_MAP = {
    "T1190": ("tcp", "443"),            # Exploit Public-Facing Application (외부 공개 웹/서비스)
    "public_facing": ("tcp", "443"),
    "T1133": ("tcp", "443"),            # External Remote Services (VPN/외부 원격 서비스)
    "external_remote": ("tcp", "443"),
    "T1566": ("tcp", "25"),             # Phishing (스피어피싱 메일 등)
    "T1021.001": ("tcp", "3389"),       # Remote Desktop Protocol (RDP)
    "T1021.002": ("tcp", "445"),        # SMB/Windows Admin Shares
    "T1021.004": ("tcp", "22"),         # SSH
    "T1021.005": ("tcp", "5900"),       # VNC
    "T1021.006": ("tcp", "5985"),       # Windows Remote Management (WinRM)
    "T1021": ("tcp", "445"),            # Remote Services (일반 측면 이동 기본값)
    "T1210": ("tcp", "445"),            # Exploitation of Remote Services
    "T1570": ("tcp", "445"),            # Lateral Tool Transfer
    "T1071.001": ("tcp", "443"),        # Application Layer Protocol: Web Protocols
    "T1071.002": ("tcp", "21"),         # File Transfer Protocols (FTP)
    "T1071.003": ("tcp", "25"),         # Mail Protocols (SMTP)
    "T1071.004": ("udp", "53"),         # DNS
}


def infer_stix_proto_port(
    tech: Optional[Dict[str, Any]], svc_name: str, target_host: str
) -> tuple[str, str]:
    """
    STIX 기법 정보에서 VCDB 공통 추론 함수를 먼저 수행하고,
    결과가 any일 경우 MITRE TID/기법명 매핑을 추가로 확인한다.
    그래도 없을 때만 ('anyProtocol', 'anyPort')를 반환한다.
    """
    raw_desc = tech.get("desc", "") if tech else ""
    tid = tech.get("tid", "").upper() if tech else ""
    tname = tech.get("name", "") if tech else ""

    # 1차: VCDB_parser의 공통 추론 함수 실행 (설명 내 포트 번호 및 일반 서비스 키워드 검사)
    proto, port = infer_proto_port(
        svc_name=svc_name,
        target_host=target_host,
        raw_text=f"{tname} {raw_desc}",
    )

    # 2차: 여전히 anyProtocol 또는 anyPort이면 MITRE 기법 ID(TID) 및 기법명으로 매핑 시도
    if proto == "anyProtocol" or port == "anyPort":
        # 정확히 일치하는 TID 또는 상위 TID 확인
        for key, (m_proto, m_port) in MITRE_TECH_PROTO_PORT_MAP.items():
            if tid == key or tid.startswith(f"{key}.") or key in svc_name.lower():
                if proto == "anyProtocol":
                    proto = m_proto
                if port == "anyPort":
                    port = m_port
                break

    return proto, port


def infer_target_host(platforms: List[str]) -> str:
    """STIX attack-pattern의 x_mitre_platforms에서 대표 TARGET_HOST 심볼을 추론한다."""
    plat_set = {p.lower() for p in platforms}
    if "ics" in plat_set:
        return "ics_plc"
    if "network" in plat_set or "network devices" in plat_set:
        return "net_gateway"
    if "linux" in plat_set and "windows" not in plat_set:
        return "linux_srv"
    if "containers" in plat_set or "iaas" in plat_set or "saas" in plat_set:
        return "cloud_srv"
    if "windows" in plat_set:
        return "win_host"
    return "srv"


def _build_schema_from_entities(
    ext_id: str,
    camp_name: str,
    techs: List[Dict[str, Any]],
    software_list: List[str],
    cves_from_vuln_objs: List[str],
) -> Dict[str, Any]:
    """추출된 기법/소프트웨어/취약점 목록을 MulVAL 공통 8대 스키마로 매핑한다."""
    all_phases = [p for t in techs for p in t["phases"]]
    all_platforms = [pl for t in techs for pl in t["platforms"]]

    initial_techs = [t for t in techs if "initial-access" in t["phases"]]
    priv_exec_techs = [
        t for t in techs
        if any(ph in t["phases"] for ph in ("privilege-escalation", "execution", "lateral-movement", "persistence"))
    ]

    is_phishing_only = (
        len(initial_techs) > 0
        and all("phishing" in t["name"].lower() for t in initial_techs)
        and not software_list
        and not priv_exec_techs
    )
    has_malware = bool(software_list) or bool(priv_exec_techs)
    has_hacking = not is_phishing_only
    is_external = True

    actions = []
    if has_hacking:
        actions.append("hacking")
    if has_malware:
        actions.append("malware")
    if any("phishing" in t["name"].lower() for t in initial_techs):
        actions.append("social")

    # 1. 대표 진입 기법 및 원격 취약점 ID (CVE 우선, 없으면 MITRE TID)
    entry_tech = initial_techs[0] if initial_techs else (techs[0] if techs else None)
    if entry_tech:
        svc_name = sanitize_atom(entry_tech["name"], default="public_service")
        found_cves = re.findall(r"CVE-\d{4}-\d+", entry_tech["desc"], re.IGNORECASE)
        if found_cves:
            remote_vul_id = f"'{found_cves[0].upper()}'"
        elif cves_from_vuln_objs:
            remote_vul_id = f"'{cves_from_vuln_objs[0].upper()}'"
        else:
            remote_vul_id = f"'MITRE-{entry_tech['tid']}'"
    else:
        svc_name = "public_service"
        remote_vul_id = f"'{cves_from_vuln_objs[0].upper()}'" if cves_from_vuln_objs else "'STIX-INITIAL-ACCESS'"

    # 2. 로컬 권한 상승 / 악성코드 실행 ID (진입 기법과 중복되지 않게 우선 선택)
    local_vul_id = None
    if has_malware:
        distinct_priv = [t for t in priv_exec_techs if not entry_tech or t["tid"] != entry_tech["tid"]]
        target_local_tech = distinct_priv[0] if distinct_priv else (priv_exec_techs[0] if priv_exec_techs else None)

        if target_local_tech:
            local_cves = re.findall(r"CVE-\d{4}-\d+", target_local_tech["desc"], re.IGNORECASE)
            if local_cves:
                local_vul_id = f"'{local_cves[0].upper()}'"
            else:
                local_vul_id = f"'MITRE-{target_local_tech['tid']}'"
        elif software_list:
            sw_tag = sanitize_atom(software_list[0]).upper()
            local_vul_id = f"'MITRE-SW-{sw_tag}'"
        else:
            local_vul_id = "'MITRE-LOCAL-EXEC'"

    # 3. 최종 목표 데이터 경로
    if "exfiltration" in all_phases:
        data_path = "'exfiltrated_data'"
    elif "impact" in all_phases:
        data_path = "'system_integrity_target'"
    else:
        data_path = "'stored_data'"

    # 측면 이동(lateral-movement) 전술 감지 시 다단계(Multi-hop) 토폴로지 활성화
    lateral_techs = [
        t for t in techs
        if "lateral-movement" in t["phases"]
        or t["tid"].startswith(("T1021", "T1550", "T1570", "T1080"))
    ]
    is_multi_hop = len(lateral_techs) > 0
    pivot_host = "dmz_web"
    final_host = infer_target_host(all_platforms)
    if is_multi_hop and final_host == pivot_host:
        final_host = "internal_srv"

    # 진입 단계 프로토콜 및 포트 추론 (정보가 없으면 anyProtocol / anyPort)
    proto, port = infer_stix_proto_port(entry_tech, svc_name, final_host)

    lateral_vul_id = None
    lateral_svc = "internal_svc"
    lateral_proto = proto
    lateral_port = port
    if is_multi_hop:
        lat_t = next((t for t in lateral_techs if not entry_tech or t["tid"] != entry_tech["tid"]), lateral_techs[0])
        lat_cves = re.findall(r"CVE-\d{4}-\d+", lat_t["desc"], re.IGNORECASE)
        lateral_vul_id = f"'{lat_cves[0].upper()}'" if lat_cves else f"'MITRE-{lat_t['tid']}'"
        lateral_svc = sanitize_atom(lat_t["name"], default="internal_svc")
        lateral_proto, lateral_port = infer_stix_proto_port(lat_t, lateral_svc, final_host)

    return {
        "is_multi_hop": is_multi_hop,
        "PIVOT_HOST": pivot_host,
        "LATERAL_VUL_ID": lateral_vul_id,
        "LATERAL_SVC": lateral_svc,
        "LATERAL_PROTO": lateral_proto,
        "LATERAL_PORT": lateral_port,
        "incident_id": ext_id,
        "campaign_name": camp_name,
        "tech_count": len(techs),
        "actions": actions,
        "has_hacking": has_hacking,
        "has_malware": has_malware,
        "is_external": is_external,
        "START_ZONE": "internet",
        "TARGET_HOST": final_host,
        "PROTO": proto,
        "PORT": port,
        "SVC_NAME": svc_name,
        "REMOTE_VUL_ID": remote_vul_id,
        "LOCAL_VUL_ID": local_vul_id,
        "DATA_PATH": data_path,
    }


def parse_stix_bundle(stix_path: str) -> List[Dict[str, Any]]:
    """
    국제 표준 STIX 2.1 Bundle JSON을 직접 읽어 유효한 침해 시나리오별
    공통 Datalog 스키마 리스트를 반환한다.
    """
    with open(stix_path, "r", encoding="utf-8") as f:
        bundle = json.load(f)

    if bundle.get("type") != "bundle" or "objects" not in bundle:
        raise ValueError("유효한 STIX 2.1 Bundle JSON 형식이 아닙니다.")

    valid_objects = [
        obj for obj in bundle["objects"]
        if not obj.get("revoked", False) and not obj.get("x_mitre_deprecated", False)
    ]
    by_id = {obj["id"]: obj for obj in valid_objects if "id" in obj}

    camp_techs = defaultdict(list)
    camp_sw = defaultdict(list)
    camp_vulns = defaultdict(list)

    for obj in valid_objects:
        if obj.get("type") == "relationship" and obj.get("relationship_type") in ("uses", "exploits"):
            src = by_id.get(obj.get("source_ref"))
            tgt = by_id.get(obj.get("target_ref"))
            if not src or not tgt or src.get("type") != "campaign":
                continue

            if tgt.get("type") == "attack-pattern":
                tid = next(
                    (r["external_id"] for r in tgt.get("external_references", []) if r.get("source_name") == "mitre-attack"),
                    tgt.get("id", "UNKNOWN_T")
                )
                phases = [p["phase_name"] for p in tgt.get("kill_chain_phases", [])]
                camp_techs[src["id"]].append({
                    "tid": tid,
                    "name": tgt.get("name", ""),
                    "phases": phases,
                    "platforms": tgt.get("x_mitre_platforms", []),
                    "desc": obj.get("description", ""),
                })
            elif tgt.get("type") in ("malware", "tool"):
                camp_sw[src["id"]].append(tgt.get("name", ""))
            elif tgt.get("type") == "vulnerability":
                vname = tgt.get("name", "")
                if vname:
                    camp_vulns[src["id"]].append(vname)

    schemas = []
    for obj in valid_objects:
        if obj.get("type") != "campaign":
            continue
        cid = obj["id"]
        techs = camp_techs[cid]
        vulns = camp_vulns[cid]
        if not techs and not vulns:
            continue

        ext_id = next(
            (r["external_id"] for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"),
            sanitize_atom(obj.get("name", Path(stix_path).stem)).upper()
        )
        schemas.append(
            _build_schema_from_entities(ext_id, obj.get("name", ext_id), techs, camp_sw[cid], vulns)
        )

    # [범용 폴백] 외부 기관(CISA 등) STIX 파일에 campaign 객체가 없고 report/attack-pattern만 있는 경우
    if not schemas:
        fallback_techs = []
        fallback_sw = []
        fallback_vulns = []
        report_name = Path(stix_path).stem

        for obj in valid_objects:
            otype = obj.get("type")
            if otype == "report" and obj.get("name"):
                report_name = obj["name"]
            elif otype == "attack-pattern":
                tid = next(
                    (r["external_id"] for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"),
                    obj.get("id", "UNKNOWN_T")
                )
                phases = [p["phase_name"] for p in obj.get("kill_chain_phases", [])]
                fallback_techs.append({
                    "tid": tid,
                    "name": obj.get("name", ""),
                    "phases": phases,
                    "platforms": obj.get("x_mitre_platforms", []),
                    "desc": obj.get("description", ""),
                })
            elif otype in ("malware", "tool") and obj.get("name"):
                fallback_sw.append(obj["name"])
            elif otype == "vulnerability" and obj.get("name"):
                fallback_vulns.append(obj["name"])

        if fallback_techs or fallback_vulns:
            ext_id = sanitize_atom(Path(stix_path).stem).upper()
            schemas.append(
                _build_schema_from_entities(ext_id, report_name, fallback_techs, fallback_sw, fallback_vulns)
            )

    return schemas


def resolve_stix_input(target_arg: str, script_dir: Path) -> tuple[Path, Optional[str]]:
    """
    입력값이 개별 STIX JSON 파일명(예: C1234 또는 C1234.json)인지,
    기존 enterprise-attack.json 내부 캠페인 ID인지 자동으로 판별한다.
    반환값: (대상_STIX_파일_경로, 내부_검색_쿼리_또는_None)
    """
    home_dir = Path.home()
    search_dirs = [
        Path.cwd(),
        script_dir / "data.mitre",
        script_dir,
        home_dir,
        home_dir / "다운로드",
        home_dir / "Downloads",
        home_dir / "Desktop",
        home_dir / "바탕화면",
    ]

    direct_path = Path(target_arg)
    if direct_path.exists() and direct_path.is_file():
        return direct_path, None

    for d in search_dirs:
        if not d.exists():
            continue
        for cand in (d / target_arg, d / f"{target_arg}.json"):
            if cand.exists() and cand.is_file():
                return cand, None

    default_stix = script_dir / "data.mitre" / "enterprise-attack.json"
    return default_stix, target_arg


if __name__ == "__main__":
    script_dir = Path(__file__).resolve().parent
    single_work_dir = script_dir / "single_run_stix"

    if len(sys.argv) < 2:
        print("사용법 1 (캠페인 ID 또는 개별 STIX 파일명): python3 STIX_parser.py <C0002_또는_C1234.json>")
        print("사용법 2 (특정 STIX 파일 내 캠페인 지정)  : python3 STIX_parser.py <캠페인_ID> <STIX_JSON_경로>")
        print("사용법 3 (전체 캠페인 일괄 Datalog 변환)  : python3 STIX_parser.py --all [STIX_JSON_경로]")
        sys.exit(1)

    target_arg = sys.argv[1].strip()

    # 모드 1: 전체 일괄 .P 변환 (--all)
    if target_arg == "--all":
        stix_path = Path(sys.argv[2]) if len(sys.argv) >= 3 else (script_dir / "data.mitre" / "enterprise-attack.json")
        if not stix_path.exists():
            print(f"[에러] STIX 2.1 JSON 파일을 찾을 수 없습니다: {stix_path}")
            sys.exit(1)

        print(f"[1/3] STIX 2.1 원본 로드 및 일괄 파싱 중: {stix_path.name}")
        all_schemas = parse_stix_bundle(str(stix_path))
        out_dir = script_dir / "output_stix_p"
        out_dir.mkdir(parents=True, exist_ok=True)
        for sc in all_schemas:
            (out_dir / f"{sc['incident_id']}.P").write_text(generate_datalog(sc), encoding="utf-8")
        print(f"[완료] 총 {len(all_schemas)}개의 STIX 시나리오를 '{out_dir}/'에 Datalog(.P)로 변환했습니다.")
        sys.exit(0)

    # 모드 2: 단건 자동 탐색 및 그래프 생성
    if len(sys.argv) >= 3:
        stix_path = Path(sys.argv[2])
        query = target_arg
    else:
        stix_path, query = resolve_stix_input(target_arg, script_dir)

    if not stix_path.exists():
        print(f"[에러] 대상 STIX 파일이나 기본 데이터셋을 찾을 수 없습니다: {stix_path}")
        sys.exit(1)

    print(f"[1/3] STIX 2.1 파일 로드: {stix_path}")
    all_schemas = parse_stix_bundle(str(stix_path))

    if not all_schemas:
        print(f"[스킵] 유효한 공격 기법이나 취약점이 없는 STIX 파일입니다: {stix_path.name}")
        sys.exit(0)

    if query is None:
        # 개별 STIX 파일 1건(예: C1234.json)을 직접 지정한 경우 첫 번째 시나리오 선택
        matched = all_schemas[0]
    else:
        q = query.upper()
        matched = next(
            (sc for sc in all_schemas if sc["incident_id"].upper() == q or q in sc["campaign_name"].upper()),
            None
        )

    if not matched:
        print(f"[에러] '{stix_path.name}' 내부에서 일치하는 캠페인을 찾을 수 없습니다: {query}")
        sys.exit(1)

    print(f"[정보] 매칭 완료: [{matched['incident_id']}] {matched['campaign_name']} (연결 기법 {matched['tech_count']}개)")
    single_work_dir.mkdir(parents=True, exist_ok=True)
    out_p = single_work_dir / f"{matched['incident_id']}.P"
    out_p.write_text(generate_datalog(matched), encoding="utf-8")

    print("-" * 55)
    print(out_p.read_text(encoding="utf-8").strip())
    print("-" * 55)
    build_and_show_graph(str(out_p), single_work_dir)
