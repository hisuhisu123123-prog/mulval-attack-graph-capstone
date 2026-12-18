def to_atom(value):
    """문자열 값을 Datalog atom으로 안전하게 감싼다."""
    value = str(value)
    value = value.replace("\\", "\\\\").replace("'", "\\'")
    return f"'{value}'"


def as_list(value):
    """문자열과 리스트를 모두 리스트 형태로 맞춘다."""
    if value is None or value == "":
        return []
    if isinstance(value, list):
        return [item for item in value if item not in (None, "")]
    return [value]


def first_value(value):
    """문자열 또는 리스트에서 첫 값을 가져온다."""
    values = as_list(value)
    return values[0] if values else None


def convert_to_datalog(incident, output_path="input.P"):
    """incident 딕셔너리를 Datalog 형식으로 저장한다."""
    facts = []

    # 단일 값 항목
    single_fields = {
        "attack_start": "attack_start",
        "target_host": "target_host",
        "privilege": "obtained_privilege",
        "final_goal": "final_goal",
    }

    for field_name, predicate in single_fields.items():
        value = first_value(incident.get(field_name))
        if value is not None:
            facts.append(f"{predicate}({to_atom(value)}).")

    # 여러 값을 가질 수 있는 항목
    list_fields = {
        "services": "accessible_service",
        "conditions": "attack_condition",
    }

    for field_name, predicate in list_fields.items():
        for value in as_list(incident.get(field_name)):
            facts.append(f"{predicate}({to_atom(value)}).")

    # 공격 단계를 입력된 순서대로 번호를 매겨 출력
    stages = as_list(incident.get("stages"))

    for number, stage in enumerate(stages, start=1):
        facts.append(f"attack_stage({number}, {to_atom(stage)}).")

    # 임시 가정: 단계가 입력 순서대로 이어진다고 기록
    for number in range(1, len(stages)):
        facts.append(f"stage_edge({number}, {number + 1}).")

    if not facts:
        raise ValueError("Datalog으로 변환할 정보가 없습니다.")

    with open(output_path, "w", encoding="utf-8") as file:
        file.write("\n".join(facts) + "\n")

    print(f"\nDatalog 파일을 저장했습니다: {output_path}")
