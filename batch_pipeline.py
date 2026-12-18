import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

# 기존 VCDB_parser.py의 변환 함수 불러오기
from VCDB_parser import parse_vcdb_file

# ==========================================
# 설정 구간
# ==========================================
VCDB_DIR = Path("./data.VCDB/vcdb/validated")
DATALOG_DIR = Path("./output_datalog")
GRAPH_BASE_DIR = Path("./output_graphs")

# True로 바꾸면 모든 그래프의 .eps 이미지까지 생성 (시간이 더 걸림)
# False면 논리 추론 및 AttackGraph.txt 생성 여부만 고속 검증
RENDER_VISUAL = False

# 전체 10,391개를 다 돌리려면 None, 먼저 100개만 테스트하려면 100 입력
TEST_LIMIT = None
# ==========================================


def run_mulval_for_file(p_file_path: Path, incident_id: str) -> str:
    """개별 사건 전용 폴더에서 graph_gen.sh를 실행하고 결과 상태를 반환한다.

    반환값: 'SUCCESS', 'EMPTY_GRAPH', 'XSB_ERROR', 'TIMEOUT'
    """
    case_dir = GRAPH_BASE_DIR / incident_id
    case_dir.mkdir(parents=True, exist_ok=True)

    # 전용 폴더로 .P 파일 복사
    target_p = case_dir / f"{incident_id}.P"
    shutil.copy2(p_file_path, target_p)

    cmd = ["graph_gen.sh", f"{incident_id}.P", "-v"]
    if RENDER_VISUAL:
        cmd.append("-p")

    try:
        res = subprocess.run(
            cmd,
            cwd=str(case_dir),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=15,  # 무한 루프 방지용 15초 타임아웃
        )
    except subprocess.TimeoutExpired:
        return "TIMEOUT"

    output_log = res.stdout + "\n" + res.stderr
    attack_graph_txt = case_dir / "AttackGraph.txt"

    if "encountered an error" in output_log:
        return "XSB_ERROR"
    elif (
        "Attack graph is empty" in output_log
        or not attack_graph_txt.exists()
        or attack_graph_txt.stat().st_size == 0
    ):
        return "EMPTY_GRAPH"
    else:
        return "SUCCESS"


def main():
    if not VCDB_DIR.exists():
        print(f"[에러] 데이터 폴더를 찾을 수 없습니다: {VCDB_DIR}")
        sys.exit(1)

    json_files = sorted(
        list(VCDB_DIR.glob("*.json")) + list(VCDB_DIR.glob("*.JSON"))
    )
    if TEST_LIMIT:
        json_files = json_files[:TEST_LIMIT]

    total_files = len(json_files)
    print(f"=== 총 {total_files}개 VCDB 파일 원큐 파이프라인 시작 ===")
    start_time = time.time()

    stats = {
        "total": total_files,
        "skipped_non_attack": 0,
        "json_parse_error": 0,
        "datalog_generated": 0,
        "graph_success": 0,
        "graph_empty": 0,
        "graph_xsb_error": 0,
        "graph_timeout": 0,
    }

    error_samples = []

    for idx, json_path in enumerate(json_files, 1):
        try:
            p_out = parse_vcdb_file(str(json_path), str(DATALOG_DIR))
        except Exception as e:
            stats["json_parse_error"] += 1
            error_samples.append((json_path.name, f"JSON_ERR: {e}"))
            continue

        if p_out is None:
            stats["skipped_non_attack"] += 1
        else:
            stats["datalog_generated"] += 1
            p_path = Path(p_out)
            incident_id = p_path.stem

            status = run_mulval_for_file(p_path, incident_id)
            if status == "SUCCESS":
                stats["graph_success"] += 1
            elif status == "EMPTY_GRAPH":
                stats["graph_empty"] += 1
                error_samples.append((json_path.name, "EMPTY_GRAPH"))
            elif status == "XSB_ERROR":
                stats["graph_xsb_error"] += 1
                error_samples.append((json_path.name, "XSB_ERROR"))
            elif status == "TIMEOUT":
                stats["graph_timeout"] += 1
                error_samples.append((json_path.name, "TIMEOUT"))

        # 500개마다 진행 상황 출력
        if idx % 500 == 0 or idx == total_files:
            elapsed = time.time() - start_time
            print(
                f"[{idx}/{total_files}] 경과: {elapsed:.1f}초 | "
                f"스킵: {stats['skipped_non_attack']} | "
                f"그래프 성공: {stats['graph_success']} | "
                f"빈 그래프/에러: {stats['graph_empty'] + stats['graph_xsb_error']}"
            )

    # 최종 요약 리포트 출력
    elapsed_total = time.time() - start_time
    print("\n" + "=" * 60)
    print(f"       VCDB -> MulVAL 원큐 파이프라인 최종 통계 ({elapsed_total:.1f}초 소요)")
    print("=" * 60)
    print(f"1. 전체 입력 JSON 파일 수       : {stats['total']:,} 개")
    print(f"2. 비공격 사고 스킵 (Error/Phys) : {stats['skipped_non_attack']:,} 개")
    print(f"3. Datalog(.P) 변환 성공 수      : {stats['datalog_generated']:,} 개")
    print("-" * 60)
    print(f"4. [최종] 공격 그래프 생성 성공  : {stats['graph_success']:,} 개")
    print(f"   - 빈 그래프 (경로 연결 실패)  : {stats['graph_empty']:,} 개")
    print(f"   - XSB 문법/실행 에러          : {stats['graph_xsb_error']:,} 개")
    print(f"   - 타임아웃                    : {stats['graph_timeout']:,} 개")
    if stats["datalog_generated"] > 0:
        rate = (stats["graph_success"] / stats["datalog_generated"]) * 100
        print(f"   => 유효 공격 사고 대비 그래프 성공률 : {rate:.2f}%")
    print("=" * 60)

    if error_samples:
        print("\n[실패/예외 샘플 상위 10개 (파서 고도화 타깃)]")
        for fname, reason in error_samples[:10]:
            print(f" - {fname} : {reason}")


if __name__ == "__main__":
    main()
