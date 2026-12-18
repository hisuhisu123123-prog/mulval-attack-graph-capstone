import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Optional

# 공격 그래프로 변환할 유효 침해 행위 키 목록
VALID_ATTACK_ACTIONS = {"hacking", "malware", "social", "misuse"}

# 서비스/공격벡터 키워드별 표준 (프로토콜, 포트) 매핑 사전
SERVICE_PROTO_PORT_MAP = {
    "https": ("tcp", "443"),
    "ssl": ("tcp", "443"),
    "tls": ("tcp", "443"),
    "web": ("tcp", "80"),               # Web application, HTTP 등
    "http": ("tcp", "80"),
    "ssh": ("tcp", "22"),               # SSH 원격 접속
    "shell": ("tcp", "22"),             # Command shell
    "rdp": ("tcp", "3389"),             # Remote Desktop (RDP)
    "remote_desktop": ("tcp", "3389"),
    "desktop": ("tcp", "3389"),         # Desktop sharing
    "smb": ("tcp", "445"),              # SMB / Windows Admin Shares
    "winrm": ("tcp", "5985"),           # Windows Remote Management
    "vnc": ("tcp", "5900"),             # VNC
    "ftp": ("tcp", "21"),               # FTP 파일 서버
    "smtp": ("tcp", "25"),              # 메일 서버 (SMTP)
    "mail": ("tcp", "25"),
    "phishing": ("tcp", "25"),          # 이메일 피싱 경로
    "dns": ("udp", "53"),               # DNS 서버
    "db_srv": ("tcp", "3306"),          # 데이터베이스 서버 기본 포트
    "sql": ("tcp", "3306"),
}


def sanitize_atom(text: str, default: str = "unknown_val") -> str:
    """Prolog 소문자 심볼(Atom) 규칙에 맞게 문자열을 정규화한다."""
    if not text or text.lower() in {"unknown", "na", "none"}:
        return default
    cleaned = re.sub(r"[^a-zA-Z0-9]+", "_", text.strip()).strip("_").lower()
    if not cleaned:
        return default
    if cleaned[0].isdigit():
        cleaned = f"v_{cleaned}"
    return cleaned


def infer_proto_port(
    svc_name: str = "",
    target_host: str = "",
    raw_text: str = "",
    explicit_proto: Optional[str] = None,
    explicit_port: Optional[Any] = None,
) -> tuple[str, str]:
    """
    명시적 값 -> 설명 텍스트 -> 서비스/벡터 키워드 순으로 프로토콜과 포트를 추출하고,
    해당 정보가 없을 경우에만 ('anyProtocol', 'anyPort')를 반환한다.
    """
    proto = None
    port = None

    # 1순위: JSON에 명시적인 protocol / port 필드가 존재하는 경우
    if explicit_proto and str(explicit_proto).lower() not in {"unknown", "na", "none", ""}:
        proto = sanitize_atom(str(explicit_proto), default="anyProtocol")
    if explicit_port is not None and str(explicit_port).lower() not in {"unknown", "na", "none", ""}:
        p_str = str(explicit_port).strip()
        port = p_str if p_str.isdigit() else sanitize_atom(p_str, default="anyPort")

    # 2순위: 설명 텍스트(summary, notes 등) 내부에 포트/프로토콜이 명시된 경우 (예: port 443, TCP/8080)
    if raw_text:
        if not port:
            m_port = re.search(r"\b(?:port|tcp/|udp/)\s*(\d{1,5})\b", raw_text, re.IGNORECASE)
            if m_port:
                port = m_port.group(1)
        if not proto:
            m_proto = re.search(r"\b(tcp|udp|icmp)\b", raw_text, re.IGNORECASE)
            if m_proto:
                proto = m_proto.group(1).lower()

    # 3순위: 공격 벡터(svc_name) 또는 자산(target_host) 키워드로 표준 프로토콜/포트 매핑
    if not proto or not port:
        combined = f"{svc_name} {target_host} {raw_text}".lower()
        for kw, (mapped_proto, mapped_port) in SERVICE_PROTO_PORT_MAP.items():
            if kw in combined:
                if not proto:
                    proto = mapped_proto
                if not port:
                    port = mapped_port
                break

    # 4순위: 정보가 전혀 없을 경우에만 anyProtocol / anyPort 사용
    return (proto or "anyProtocol"), (port or "anyPort")


def extract_target_host(asset_dict: Dict[str, Any]) -> str:
    """asset 딕셔너리에서 사람(P -)을 제외하고 대표 IT 자산(TARGET_HOST) 심볼을 추출한다."""
    assets = asset_dict.get("assets", [])
    if not assets or not isinstance(assets, list):
        return "srv"

    varieties = [
        item.get("variety", "") for item in assets if isinstance(item, dict)
    ]
    it_varieties = [
        v for v in varieties if v.startswith(("S -", "U -", "N -", "T -"))
    ]
    target_list = it_varieties if it_varieties else varieties

    for v in target_list:
        if "Web application" in v:
            return "web_app"
    for v in target_list:
        if "Database" in v:
            return "db_srv"
    for v in target_list:
        if "File" in v:
            return "file_srv"
    for v in target_list:
        if "Mail" in v:
            return "mail_srv"
    for v in target_list:
        if "Laptop" in v or "Desktop" in v:
            return "user_pc"

    first_var = target_list[0] if target_list else ""
    if " - " in first_var:
        first_var = first_var.split(" - ", 1)[1]
    return sanitize_atom(first_var, default="srv")


def extract_common_schema(vcdb_data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """원본 VCDB JSON에서 8개 공통 칼럼 및 분기 플래그를 추출한다."""
    action = vcdb_data.get("action", {})
    if not isinstance(action, dict):
        return None

    if not any(key in action for key in VALID_ATTACK_ACTIONS):
        return None

    actor = vcdb_data.get("actor", {})
    asset = vcdb_data.get("asset", {})
    attribute = vcdb_data.get("attribute", {})

    has_hacking = "hacking" in action
    has_malware = "malware" in action
    is_external = "external" in actor

    target_host = extract_target_host(asset)
    start_zone = "internet" if is_external else target_host

    svc_name = "unknown_svc"
    hacking_info = action.get("hacking", {}) if has_hacking else {}
    vectors = hacking_info.get("vector", [])
    if vectors and isinstance(vectors, list):
        first_vec = vectors[0]
        if first_vec and first_vec.lower() != "unknown":
            svc_name = sanitize_atom(first_vec, default="unknown_svc")

    # 프로토콜과 포트를 추출 (정보가 없을 경우에만 anyProtocol, anyPort로 설정)
    explicit_proto = vcdb_data.get("protocol") or hacking_info.get("protocol")
    explicit_port = vcdb_data.get("port") or hacking_info.get("port")
    raw_notes = f"{vcdb_data.get('summary', '')} {hacking_info.get('notes', '')}"
    proto, port = infer_proto_port(
        svc_name=svc_name,
        target_host=target_host,
        raw_text=raw_notes,
        explicit_proto=explicit_proto,
        explicit_port=explicit_port,
    )

    remote_vul_id = None
    if has_hacking:
        cve_raw = hacking_info.get("cve", "")
        if isinstance(cve_raw, str) and cve_raw.strip():
            first_cve = cve_raw.split(";")[0].strip()
            remote_vul_id = f"'{first_cve}'"
        else:
            varieties = hacking_info.get("variety", [])
            if varieties and varieties[0].lower() != "unknown":
                tag = sanitize_atom(varieties[0]).upper()
                remote_vul_id = f"'VCDB-HACK-{tag}'"
            else:
                remote_vul_id = "'VCDB-IN-INFILTRATE'"
    else:
        remote_vul_id = "'VCDB-INITIAL-ACCESS'"

    local_vul_id = None
    if has_malware:
        malware_info = action.get("malware", {})
        mal_varieties = malware_info.get("variety", [])
        if "Ransomware" in mal_varieties:
            local_vul_id = "'VCDB-MAL-RANSOMWARE'"
        elif mal_varieties and mal_varieties[0].lower() != "unknown":
            tag = sanitize_atom(mal_varieties[0]).upper()
            local_vul_id = f"'VCDB-MAL-{tag}'"
        else:
            local_vul_id = "'VCDB-MAL-EXEC'"

    data_path = "'stored_data'"
    conf_info = attribute.get("confidentiality", {})
    if isinstance(conf_info, dict):
        states = conf_info.get("state", [])
        if states and isinstance(states, list):
            if any("stored" in s.lower() for s in states):
                data_path = "'stored_data'"
            elif states[0].lower() != "unknown":
                data_path = f"'{sanitize_atom(states[0])}_data'"

    return {
        "incident_id": vcdb_data.get("incident_id", "unknown_id"),
        "actions": list(action.keys()),
        "has_hacking": has_hacking,
        "has_malware": has_malware,
        "is_external": is_external,
        "START_ZONE": start_zone,
        "TARGET_HOST": target_host,
        "PROTO": proto,
        "PORT": port,
        "SVC_NAME": svc_name,
        "REMOTE_VUL_ID": remote_vul_id,
        "LOCAL_VUL_ID": local_vul_id,
        "DATA_PATH": data_path,
    }


def generate_datalog(schema: dict) -> str:
    """공통 8대 스키마(단일 호스트 및 다단계 측면 이동 지원)를 MulVAL Datalog(.P)로 변환한다."""
    start_zone = schema["START_ZONE"]
    target_host = schema["TARGET_HOST"]
    proto = schema["PROTO"]
    port = schema["PORT"]
    svc_name = schema["SVC_NAME"]
    remote_vul = schema["REMOTE_VUL_ID"]
    local_vul = schema.get("LOCAL_VUL_ID")
    data_path = schema["DATA_PATH"]

    # 다단계 측면 이동(Multi-hop Lateral Movement) 모드
    if schema.get("is_multi_hop"):
        pivot_host = schema.get("PIVOT_HOST", "dmz_web")
        lateral_vul = schema.get("LATERAL_VUL_ID", "'MITRE-T1021'")
        lateral_svc = schema.get("LATERAL_SVC", "internal_rpc")
        lat_proto = schema.get("LATERAL_PROTO", proto)
        lat_port = schema.get("LATERAL_PORT", port)

        lines = [
            f"attackerLocated({start_zone}).",
            f"attackGoal(execCode({target_host}, root)).",
            "",
            f"hacl({start_zone}, {pivot_host}, {proto}, {port}).",
            f"networkServiceInfo({pivot_host}, {svc_name}, {proto}, {port}, root).",
            f"vulExists({pivot_host}, {remote_vul}, {svc_name}).",
            f"vulProperty({remote_vul}, remoteExploit, privEscalation).",
            "",
            f"hacl({pivot_host}, {target_host}, {lat_proto}, {lat_port}).",
            f"networkServiceInfo({target_host}, {lateral_svc}, {lat_proto}, {lat_port}, root).",
            f"vulExists({target_host}, {lateral_vul}, {lateral_svc}).",
            f"vulProperty({lateral_vul}, remoteExploit, privEscalation).",
            "",
            f"dataLocated({target_host}, {data_path}).",
        ]
        return "\n".join(lines) + "\n"

    # 단일 호스트(1~2단계) 모드
    lines = [
        f"attackerLocated({start_zone}).",
        f"attackGoal(execCode({target_host}, root)).",
        f"hacl({start_zone}, {target_host}, {proto}, {port}).",
        f"networkServiceInfo({target_host}, {svc_name}, {proto}, {port}, {'user' if local_vul else 'root'}).",
        f"vulExists({target_host}, {remote_vul}, {svc_name}).",
        f"vulProperty({remote_vul}, remoteExploit, privEscalation).",
    ]
    if local_vul:
        lines.extend([
            f"localServiceInfo({target_host}, local_os, root).",
            f"vulExists({target_host}, {local_vul}, local_os).",
            f"vulProperty({local_vul}, localExploit, privEscalation).",
        ])
    lines.append(f"dataLocated({target_host}, {data_path}).")
    return "\n".join(lines) + "\n"


def parse_vcdb_file(json_path: str, output_dir: str) -> Optional[str]:
    """VCDB JSON 파일을 읽어 공통 스키마를 추출하고 Datalog(.P) 파일로 저장한다."""
    with open(json_path, "r", encoding="utf-8") as f:
        vcdb_data = json.load(f)

    schema = extract_common_schema(vcdb_data)
    if not schema:
        return None

    datalog_text = generate_datalog(schema)
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    file_stem = sanitize_atom(schema["incident_id"], default=Path(json_path).stem)
    out_p_path = out_dir / f"{file_stem}.P"
    out_p_path.write_text(datalog_text, encoding="utf-8")
    return str(out_p_path)


def build_and_show_graph(p_file_path: str, work_dir: Path) -> None:
    """변환된 .P 파일로 MulVAL 공격 그래프를 생성하고 PNG 이미지 창을 바로 띄운다."""
    abs_p_path = Path(p_file_path).resolve()
    p_content = abs_p_path.read_text(encoding="utf-8")

    if work_dir.exists():
        shutil.rmtree(work_dir)
    work_dir.mkdir(parents=True, exist_ok=True)

    local_p_path = work_dir / abs_p_path.name
    local_p_path.write_text(p_content, encoding="utf-8")

    print("[2/3] MulVAL 추론 엔진(graph_gen.sh) 실행 중...")
    proc = subprocess.run(
        ["graph_gen.sh", local_p_path.name, "-v"],
        cwd=str(work_dir),
        capture_output=True,
        text=True,
    )

    dot_file = work_dir / "AttackGraph.dot"
    txt_file = work_dir / "AttackGraph.txt"

    if not txt_file.exists() or txt_file.stat().st_size == 0 or not dot_file.exists():
        print("[실패] 공격 그래프 경로를 연결하지 못했습니다 (EMPTY_GRAPH 또는 XSB 오류).")
        if proc.stderr:
            print(proc.stderr.strip())
        return

    png_file = work_dir / "AttackGraph.png"
    print("[3/3] GraphViz(dot)로 공격 그래프 렌더링 및 뷰어 실행 중...")
    subprocess.run(
        ["dot", "-Tpng", "AttackGraph.dot", "-o", "AttackGraph.png"],
        cwd=str(work_dir),
        check=True,
    )

    print(f"[완료] 그래프 이미지 생성됨: {png_file}")
    subprocess.Popen(
        ["xdg-open", str(png_file)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


if __name__ == "__main__":
    script_dir = Path(__file__).resolve().parent
    home_dir = Path.home()
    single_work_dir = script_dir / "single_run"

    # 파일명만 입력했을 때 자동으로 탐색할 주요 폴더 목록
    search_dirs = [
        Path.cwd(),                                      # 1. 현재 작업 폴더
        script_dir / "data.VCDB/vcdb/validated",         # 2. 기본 VCDB 데이터셋 폴더
        script_dir,                                      # 3. parser 폴더
        home_dir,                                        # 4. 홈 폴더 (~)
        home_dir / "다운로드",                           # 5. 한글 다운로드 폴더
        home_dir / "Downloads",                          # 6. 영문 Downloads 폴더
        home_dir / "Desktop",                            # 7. 바탕화면
        home_dir / "바탕화면",
    ]

    if len(sys.argv) < 2:
        print("사용법: python3 VCDB_parser.py <JSON_파일명_또는_경로_또는_incident_id>")
        print("예시 1: python3 VCDB_parser.py AF2BB762-BE40-4BA0-9618-CE0CE3506AE4.json")
        print("예시 2: python3 VCDB_parser.py 5384A8D9-A960-4F00-B7F2-985BFE967D1F")
        sys.exit(1)

    target_arg = sys.argv[1].strip()
    target_path = Path(target_arg)

    # 1. 직접 지정한 경로가 없으면 주요 폴더들에서 파일명으로 탐색
    if not target_path.exists():
        found_by_name = None
        for d in search_dirs:
            if not d.exists():
                continue
            for cand in (d / target_arg, d / f"{target_arg}.json"):
                if cand.exists():
                    found_by_name = cand
                    break
            if found_by_name:
                break

        if found_by_name:
            target_path = found_by_name
        else:
            # 2. 파일명이 UUID와 다를 경우 주요 폴더 내 JSON의 incident_id 검색
            clean_id = target_arg.replace(".json", "").lower()
            print(f"[탐색] 파일명이 달라 주요 폴더 내 incident_id({clean_id}) 검색 중...")
            found_by_id = None
            for d in search_dirs:
                if not d.exists():
                    continue
                for jf in d.glob("*.json"):
                    try:
                        with open(jf, "r", encoding="utf-8") as f:
                            if clean_id in f.read().lower():
                                found_by_id = jf
                                break
                    except Exception:
                        continue
                if found_by_id:
                    break
            if found_by_id:
                target_path = found_by_id

    if not target_path.exists():
        print(f"[에러] 해당 파일이나 incident_id를 찾을 수 없습니다: {target_arg}")
        sys.exit(1)

    print(f"[1/3] 대상 파일 발견: {target_path}")
    print(f"[1/3] VCDB JSON 파싱 및 Datalog(.P) 변환 중: {target_path.name}")
    res = parse_vcdb_file(str(target_path), str(single_work_dir))

    if res:
        print("-" * 55)
        with open(res, "r", encoding="utf-8") as f:
            print(f.read().strip())
        print("-" * 55)
        build_and_show_graph(res, single_work_dir)
    else:
        print(f"[스킵(비공격 사고)] 침투/공격 행위가 없는 데이터입니다: {target_path.name}")
