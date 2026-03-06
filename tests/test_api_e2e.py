"""
E2E API测试脚本 — 发送阿里云告警到API, 触发L2 CrewAI研判
记录完整推理过程到trace文件
"""
import json
import sys
import time
from pathlib import Path

import httpx

BASE_URL = "http://localhost:8000"

def main():
    # 1. 健康检查
    print("=" * 60)
    print("  威胁研判智能体 — E2E API 测试")
    print("=" * 60)

    try:
        r = httpx.get(f"{BASE_URL}/", timeout=5)
        print(f"\n✅ 服务运行中: {r.json()}")
    except Exception as e:
        print(f"\n❌ 服务未启动: {e}")
        print("   请先运行: python -m src.main")
        return

    # 2. 读取阿里云告警文件
    alert_file = Path("tests/fixtures/ali_edr_alert.json")
    with open(alert_file, "r", encoding="utf-8") as f:
        alert_data = json.load(f)

    print(f"\n📂 加载告警文件: {alert_file}")
    print(f"   告警类型: {alert_data.get('SuspEvents', [{}])[0].get('AlarmEventNameDisplay', 'Unknown')}")
    print(f"   严重级别: {alert_data.get('SuspEvents', [{}])[0].get('Level', 'Unknown')}")

    # 3. 提交告警并强制L2研判
    print("\n🚀 提交告警，强制L2 CrewAI深度研判...")
    print("   (需要等待3个Agent顺序执行: 研判→溯源→报告)")
    print("   预计耗时2-5分钟...")
    print("   💡 完整推理过程会输出在 python -m src.main 的控制台中\n")

    start = time.time()
    try:
        response = httpx.post(
            f"{BASE_URL}/api/v1/alerts",
            json={
                "alerts": [alert_data],
                "source_hint": "ali_cloud_sec",
                "force_level": "L2",
            },
            timeout=600,  # 10分钟超时
        )
        elapsed = time.time() - start

        if response.status_code == 200:
            result = response.json()
            print(f"✅ 研判完成! 耗时: {elapsed:.1f}秒\n")
            print(json.dumps(result, ensure_ascii=False, indent=2))

            # 4. 获取告警ID用于查询报告
            if result.get("results"):
                alert_id = result["results"][0].get("alert_id", "")
                print(f"\n📋 告警ID: {alert_id}")

                # 5. 获取完整研判结果(包含推理链)
                detail_resp = httpx.get(f"{BASE_URL}/api/v1/triage/{alert_id}", timeout=10)
                if detail_resp.status_code == 200:
                    detail = detail_resp.json()
                    # 保存完整研判结果(含推理链)
                    trace_file = Path(f"tests/output/trace_{alert_id[:8]}.json")
                    trace_file.parent.mkdir(parents=True, exist_ok=True)
                    trace_file.write_text(
                        json.dumps(detail, ensure_ascii=False, indent=2),
                        encoding="utf-8"
                    )
                    print(f"\n📊 完整研判结果已保存到: {trace_file}")

                # 6. 获取Markdown报告
                print(f"\n{'=' * 60}")
                print("  研判报告 (Markdown)")
                print(f"{'=' * 60}\n")

                report_resp = httpx.get(f"{BASE_URL}/api/v1/reports/{alert_id}", timeout=10)
                if report_resp.status_code == 200:
                    # 保存报告到文件
                    report_file = Path(f"tests/output/report_{alert_id[:8]}.md")
                    report_file.parent.mkdir(parents=True, exist_ok=True)
                    report_file.write_text(report_resp.text, encoding="utf-8")
                    print(report_resp.text)
                    print(f"\n📄 报告已保存到: {report_file}")
                else:
                    print(f"❌ 获取报告失败: {report_resp.status_code}")
        else:
            print(f"❌ 请求失败: {response.status_code}")
            print(response.text)

    except httpx.TimeoutException:
        elapsed = time.time() - start
        print(f"⏰ 请求超时 ({elapsed:.0f}秒)")
    except Exception as e:
        elapsed = time.time() - start
        print(f"❌ 错误: {e} ({elapsed:.0f}秒)")

    print(f"\n{'=' * 60}")
    print("  💡 查看推理过程的方法:")
    print("  1. 服务端控制台 (python -m src.main) → Agent的思维链")
    print("  2. tests/output/trace_*.json → 完整告警数据+推理链")
    print("  3. tests/output/report_*.md → 报告中的推理过程章节")
    print(f"{'=' * 60}")


if __name__ == "__main__":
    main()
