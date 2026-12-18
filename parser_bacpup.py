import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
import re
from pypdf import PdfReader


def empty_model():
    """침해사례에서 확인한 내용을 담는 공통 구조."""
    return {
         "incident": {
            "title": None,
            "description": None,
            "date": None,
        },
        "vulnerabilities": [],
        "attack_steps": [],
        "indicators": [],
        "evidence": [],
    }

def parse_json(file_path):
    """STIX 또는 MISP JSON을 공통 침해사례 데이터로 변환한다."""
    with file_path.open(encoding="utf-8") as file:
        source = json.load(file)

    # 공통 출력 구조. 자료에서 못 찾은 값은 비워 둔다.
    model = {
        "incident": {
            "title": None,
            "description": None,
            "date": None,
        },
        "vulnerabilities": [],
        "attack_steps": [],
        "step_relations": [],
        "indicators": [],
        "evidence": [],
        "scenario": {
            "start_host": None,
            "target_host": None,
            "target_privilege": None,
            "goal": None,
        },
    }

    def add_unique(items, value):
        """중복되지 않은 값만 목록에 추가한다."""
        if value not in items:
            items.append(value)

    def find_cves(text):
        """문자열에서 CVE 번호를 찾는다."""
        if not isinstance(text, str):
            return []

        return sorted({
            cve.upper()
            for cve in re.findall(
                r"CVE-\d{4}-\d+",
                text,
                re.IGNORECASE,
            )
        })

    def walk(value):
        """중첩된 JSON의 모든 객체를 순회한다."""
        if isinstance(value, dict):
            yield value
            for child in value.values():
                yield from walk(child)
        elif isinstance(value, list):
            for child in value:
                yield from walk(child)

    def add_vulnerability(cve_id):
        """CVE를 공통 취약점 형식으로 추가한다."""
        item = {
            "host_id": None,
            "cve_id": cve_id,
            "service": None,
        }
        add_unique(model["vulnerabilities"], item)

    # ---------------------------------------------------------
    # STIX Bundle: 최상위에 objects 목록이 있는 JSON
    # ---------------------------------------------------------
    if isinstance(source, dict) and isinstance(source.get("objects"), list):
        for obj in source["objects"]:
            obj_type = obj.get("type")

            # 보고서에서 사건 제목, 설명, 날짜를 가져온다.
            if obj_type == "report":
                model["incident"]["title"] = (
                    obj.get("name") or model["incident"]["title"]
                )
                model["incident"]["description"] = (
                    obj.get("description")
                    or model["incident"]["description"]
                )
                model["incident"]["date"] = (
                    obj.get("published")
                    or obj.get("created")
                    or model["incident"]["date"]
                )

                for field in ("name", "description", "published"):
                    if obj.get(field):
                        add_unique(model["evidence"], {
                            "field": f"report.{field}",
                            "value": obj[field],
                        })

            # 공격기법 객체에서 이름과 ATT&CK ID를 가져온다.
            elif obj_type == "attack-pattern":
                name = obj.get("name")
                technique_id = None

                # 이름 끝의 [T1190] 같은 ID를 읽는다.
                if name:
                    match = re.search(
                        r"\[(T\d{4}(?:\.\d{3})?)\]",
                        name,
                    )
                    if match:
                        technique_id = match.group(1)

                # STIX 외부 참조에 ATT&CK ID가 있으면 우선 사용한다.
                for ref in obj.get("external_references", []):
                    if ref.get("source_name") == "mitre-attack":
                        technique_id = ref.get("external_id") or technique_id
                        break

                if name or technique_id:
                    add_unique(model["attack_steps"], {
                        "name": name,
                        "technique_id": technique_id,
                    })

            # 침해지표 객체에서 STIX 패턴을 보존한다.
            elif obj_type == "indicator":
                if obj.get("pattern"):
                    indicator_types = obj.get("indicator_types") or []
                    add_unique(model["indicators"], {
                        "type": (
                            indicator_types[0]
                            if indicator_types
                            else obj.get("pattern_type", "unknown")
                        ),
                        "value": obj["pattern"],
                    })

        # 보고서 설명이나 제목에 문장으로 적힌 CVE도 찾는다.
        for obj in source["objects"]:
            if obj.get("type") == "report":
                text = " ".join([
                    obj.get("name", ""),
                    obj.get("description", ""),
                ])
                for cve_id in find_cves(text):
                    add_vulnerability(cve_id)

        # STIX의 객체 관계는 공격 단계 순서라고 단정하지 않는다.
        # 따라서 step_relations는 명시적인 공격 순서가 없으면 빈 목록이다.

    # ---------------------------------------------------------
    # MISP Event: 최상위에 response 목록이 있는 JSON
    # ---------------------------------------------------------
    elif (
        isinstance(source, dict)
        and isinstance(source.get("response"), list)
        and source["response"]
    ):
        event = source["response"][0].get("Event", {})

        model["incident"]["title"] = event.get("info")
        model["incident"]["date"] = event.get("date")

        # MISP EventReport 본문을 사건 설명으로 사용한다.
        descriptions = []
        for report in event.get("EventReport", []):
            content = report.get("content")
            if content:
                descriptions.append(content)
                add_unique(model["evidence"], {
                    "field": "EventReport.content",
                    "value": content,
                })

        if descriptions:
            model["incident"]["description"] = "\n\n".join(descriptions)

        if event.get("info"):
            add_unique(model["evidence"], {
                "field": "Event.info",
                "value": event["info"],
            })

        # Event Attribute를 지표로 가져온다.
        for attribute in event.get("Attribute", []):
            value = attribute.get("value")
            if value is None:
                continue

            add_unique(model["indicators"], {
                "type": attribute.get("type", "unknown"),
                "value": value,
            })

            for cve_id in find_cves(str(value)):
                add_vulnerability(cve_id)

        # MISP Object 안의 Attribute도 지표로 가져온다.
        for obj in event.get("Object", []):
            for attribute in obj.get("Attribute", []):
                value = attribute.get("value")
                if value is None:
                    continue

                add_unique(model["indicators"], {
                    "type": attribute.get(
                        "type",
                        obj.get("name", "unknown"),
                    ),
                    "value": value,
                })

                for cve_id in find_cves(str(value)):
                    add_vulnerability(cve_id)

        # ATT&CK 관련 Galaxy Cluster만 공격기법 후보로 넣는다.
        for galaxy in event.get("Galaxy", []):
            galaxy_name = str(galaxy.get("name", "")).lower()
            galaxy_type = str(galaxy.get("type", "")).lower()

            is_attack_galaxy = (
                "attack-pattern" in galaxy_type
                or "mitre-attack-pattern" in galaxy_name
                or "attack pattern" in galaxy_name
            )

            if not is_attack_galaxy:
                continue

            for cluster in galaxy.get("GalaxyCluster", []):
                name = cluster.get("value")
                meta = cluster.get("meta", {})
                technique_id = (
                    meta.get("external_id")
                    or meta.get("mitre_id")
                )

                if name:
                    add_unique(model["attack_steps"], {
                        "name": name,
                        "technique_id": technique_id,
                    })

        # MISP 사건 설명에서도 CVE를 찾는다.
        event_text = " ".join([
            event.get("info", ""),
            model["incident"]["description"] or "",
        ])
        for cve_id in find_cves(event_text):
            add_vulnerability(cve_id)

    else:
        raise ValueError(
            "지원하지 않는 JSON 구조입니다. "
            "STIX Bundle 또는 MISP Event 형식인지 확인하세요."
        )

    # 어떤 포맷에서도 명시적으로 적힌 시나리오 필드만 가져온다.
    aliases = {
        "start_host": {
            "start_host", "source_host", "src_host", "attacker_host",
        },
        "target_host": {
            "target_host", "destination_host", "dst_host", "victim_host",
        },
        "target_privilege": {
            "target_privilege", "privilege", "privilege_level",
            "access_level",
        },
        "goal": {
            "goal", "objective", "final_goal", "target_objective",
        },
    }

    normalized_aliases = {
        field: {
            re.sub(r"[^a-z0-9]", "", alias.lower())
            for alias in names
        }
        for field, names in aliases.items()
    }

    for obj in walk(source):
        for key, value in obj.items():
            normalized_key = re.sub(r"[^a-z0-9]", "", str(key).lower())

            for field, names in normalized_aliases.items():
                if (
                    normalized_key in names
                    and value not in (None, "")
                    and model["scenario"][field] is None
                    and isinstance(value, (str, int, float))
                ):
                    model["scenario"][field] = str(value)

    return model

def main():
    if len(sys.argv) != 2:
        print("사용법: python3 parser.py 입력파일.xml/json")
        sys.exit(1)

    input_file = Path(sys.argv[1])

    if not input_file.is_file():
        print(f"오류: 파일을 찾을 수 없습니다: {input_file}")
        sys.exit(1)

    try:
        extension = input_file.suffix.lower()

        if extension == ".json":
            model = parse_json(input_file)
        elif extension == ".xml":
            model = parse_xml(input_file)
        else:
            print("오류: 현재 지원 형식은 XML,JSON,PDF입니다.")
            sys.exit(1)

    except (ET.ParseError, json.JSONDecodeError, ValueError) as error:
        print(f"입력 파일을 읽지 못했습니다: {error}")
        sys.exit(1)

    output_file = input_file.with_name(input_file.stem + "_common.json")

    with output_file.open("w", encoding="utf-8") as file:
        json.dump(model, file, ensure_ascii=False, indent=2)

    print(f"공통 데이터로 변환했습니다: {output_file}")


if __name__ == "__main__":
    main()

