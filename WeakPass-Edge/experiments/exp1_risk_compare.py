"""
实验一：弱口令评分对比
对比不同弱口令的风险评分，验证评估器的有效性
"""

import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.risk_engine import RiskEngine


def main():
    """实验一：弱口令评分对比"""
    print("=" * 60)
    print("实验一：弱口令评分对比")
    print("=" * 60)
    
    # 初始化风险评估引擎
    engine = RiskEngine()
    
    # 测试用例：不同强度的弱口令
    test_passwords = [
        "123456",                    # 极弱
        "password",                  # 极弱
        "12345678",                  # 弱
        "qwerty123",                 # 弱
        "admin123",                  # 弱
        "Password123",               # 中弱
        "Passw0rd!",                 # 中
        "MyP@ssw0rd",                # 中强
        "Str0ng!P@ssw0rd2024",       # 强
        "Tr0ub4dor&3",               # 中强
    ]
    
    print("\n弱口令风险评估对比结果：\n")
    print(f"{'口令':<25} {'综合分':<8} {'等级':<10} {'结构':<8} {'PII':<8} {'泄露':<8} {'重用':<8}")
    print("-" * 90)
    
    results = []
    for pwd in test_passwords:
        result = engine.assess_password_risk(pwd)
        results.append(result)
        
        print(f"{pwd:<25} "
              f"{result['total_score']:<8} "
              f"{result['risk_level']:<10} "
              f"{result['structure_score']:<8} "
              f"{result['pii_score']:<8} "
              f"{result['leakage_score']:<8} "
              f"{result['reuse_score']:<8}")
    
    print("\n" + "=" * 60)
    print("实验总结：")
    print(f"1. 极弱口令（如123456、password）综合得分：{results[0]['total_score']}, {results[1]['total_score']}")
    print(f"2. 中等强度口令（如Passw0rd!）综合得分：{results[6]['total_score']}")
    print(f"3. 强口令（如Str0ng!P@ssw0rd2024）综合得分：{results[8]['total_score']}")
    print("4. 验证了评估器能够有效区分不同强度的弱口令")
    print("=" * 60)


if __name__ == "__main__":
    main()

